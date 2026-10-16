# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Derive bounded CEL mappings without calling tools or contacting the daemon.

Compensation parameters prefer the physical result, then a before image, then
the original arguments. Missing required parameters deliberately produce a CEL
evaluation error; an absent optional parameter retains its Python default.
"""

from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping


@dataclass(frozen=True)
class InferredCompensation:
    compensate_arg_cel: Mapping[str, str]
    resource_id_extractor_cel: str


def _lookup(namespace: str, key: str) -> str:
    return f"{namespace}[{json.dumps(key)}]"


def _choose(candidates: list[tuple[str, str]], fallback: str | None = None) -> str:
    # The last unconditional lookup is intentional: required missing values
    # fail closed instead of being replaced by null or an invented identifier.
    if fallback is None:
        namespace, key = candidates[-1]
        fallback = _lookup(namespace, key)
        candidates = candidates[:-1]
    for namespace, key in reversed(candidates):
        fallback = f"({json.dumps(key)} in {namespace} ? {_lookup(namespace, key)} : {fallback})"
    return fallback


def _literal(value: Any) -> str:
    budget = [8192]

    def check(item, depth=0):
        budget[0] -= 1
        if budget[0] < 0 or depth > 32:
            raise ValueError("compensation default is too complex")
        if item is None or type(item) in (str, bool, int, float):
            return
        if type(item) in (tuple, list):
            for child in item:
                check(child, depth + 1)
            return
        if type(item) is dict and all(type(key) is str for key in item):
            for child in item.values():
                check(child, depth + 1)
            return
        raise ValueError("compensation defaults must be JSON values; supply explicit CEL")

    check(value)
    try:
        result = json.dumps(value, allow_nan=False, separators=(",", ":"))
        if len(result.encode()) > 65536:
            raise ValueError("compensation default exceeds 64 KiB")
        return result
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("compensation default is not a finite JSON value") from exc


def infer_compensation(
    forward_fn: Callable,
    compensate_fn: Callable,
    *,
    arg_overrides: Mapping[str, str] | None = None,
    resource_id_extractor_cel: str = "",
) -> InferredCompensation:
    """Infer Saga mappings; explicit expressions override individual fields.

    A parameter such as ``vm_id`` may bind ``forward_result.id``. The fallback
    order is otherwise the same for every parameter. Resource identifiers are
    cast with native CEL ``string`` so integer provider IDs remain usable in
    resource invalidation and rewind records.
    """
    if not callable(forward_fn) or not callable(compensate_fn):
        raise TypeError("forward and compensation functions must be callable")
    inspect.signature(forward_fn)
    parameters = inspect.signature(compensate_fn).parameters
    if len(parameters) > 128:
        raise ValueError("compensation signature exceeds 128 parameters")
    expressions = dict(arg_overrides or {})
    has_kwargs = any(value.kind is value.VAR_KEYWORD for value in parameters.values())
    for name, expression in expressions.items():
        if (
            (name not in parameters and not has_kwargs)
            or not isinstance(expression, str)
            or not expression
        ):
            raise ValueError("explicit compensation CEL must name a signature parameter")
    for name, parameter in parameters.items():
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            continue
        if name in expressions:
            continue
        context = {
            "forward_args": "forward_args",
            "args": "forward_args",
            "forward_result": "forward_result",
            "result": "forward_result",
            "before_image": "before_image",
            "before": "before_image",
        }.get(name)
        if context is not None:
            expressions[name] = context
            continue
        result_keys = [name]
        if name.endswith("_id") and name != "id":
            result_keys.append("id")
        elif name == "id":
            result_keys.extend(("uid", "resource_id"))
        candidates = [("forward_result", key) for key in dict.fromkeys(result_keys)]
        candidates.extend((("before_image", name), ("forward_args", name)))
        default = (
            None if parameter.default is inspect.Parameter.empty else _literal(parameter.default)
        )
        expressions[name] = _choose(candidates, default)

    if not resource_id_extractor_cel:
        keys = ["id", "uid", "resource_id"]
        ordinary = [
            name
            for name, parameter in parameters.items()
            if parameter.kind not in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD)
            and name
            not in ("forward_args", "args", "forward_result", "result", "before_image", "before")
        ]
        if ordinary:
            keys.append(ordinary[0])
        candidates = [("forward_result", key) for key in dict.fromkeys(keys)]
        # Result IDs are authoritative. The first compensation parameter may
        # also identify an existing resource in a before image or input.
        if ordinary:
            first = ordinary[0]
            candidates.extend((("before_image", first), ("forward_args", first)))
        # Resource tracking is optional for providers without a primary key.
        # Required compensation parameters retain their fail-closed lookup.
        resource_id_extractor_cel = f"string({_choose(candidates, json.dumps(''))})"
    return InferredCompensation(expressions, resource_id_extractor_cel)
