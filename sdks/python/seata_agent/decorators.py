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

"""Tool classification, signature inference, and transactional decorators."""

import hashlib
import inspect
from dataclasses import dataclass, field, replace
from enum import IntEnum
from functools import wraps
from inspect import BoundArguments, signature
from typing import Any, Callable, Mapping

from .auto_cel import infer_compensation
from .schema_mock import schema_mock_for_function


class SideEffectLevel(IntEnum):
    L0_READ_ONLY = 1
    L1_SQL_AT = 2
    L2_SAGA_API = 3
    L2_SANDBOX_COW = 4
    L3_DEFERRED_TCC = 5


@dataclass(frozen=True)
class ToolSpec:
    level: SideEffectLevel | int
    compensate_tool_name: str = ""
    compensate_arg_cel: Mapping[str, str] = field(default_factory=dict)
    before_probe_tool_name: str = ""
    before_probe_arg_cel: Mapping[str, str] = field(default_factory=dict)
    resource_id_extractor_cel: str = ""
    lock_key: str | Callable[[Mapping[str, Any]], str] = ""
    workspace_dir: str | Callable[[Mapping[str, Any]], str] = ""
    require_human_approval: bool = False
    custom_mock_receipt_json: str = ""
    taint_tags: tuple[str, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "level", SideEffectLevel(self.level))
        object.__setattr__(self, "compensate_arg_cel", dict(self.compensate_arg_cel))
        object.__setattr__(self, "before_probe_arg_cel", dict(self.before_probe_arg_cel))
        object.__setattr__(self, "taint_tags", tuple(self.taint_tags))
        if self.level == SideEffectLevel.L2_SAGA_API and not self.compensate_tool_name:
            raise ValueError("Saga tools require a compensation function name")
        if self.level == SideEffectLevel.L2_SANDBOX_COW and not self.workspace_dir:
            raise ValueError("sandbox tools require a workspace directory")
        if self.level == SideEffectLevel.L1_SQL_AT:
            raise ValueError("use client.sql for L1 SQL AT execution")


def _bind_mapping(fn_signature, arguments):
    arguments = dict(arguments)
    unknown = set(arguments) - set(fn_signature.parameters)
    if unknown:
        keyword_parameter = next(
            (p.name for p in fn_signature.parameters.values() if p.kind is p.VAR_KEYWORD), None
        )
        if keyword_parameter is None:
            raise TypeError(f"unexpected callback arguments: {sorted(unknown)!r}")
        extras = dict(arguments.get(keyword_parameter, {}))
        extras.update({name: arguments.pop(name) for name in unknown})
        arguments[keyword_parameter] = extras
    bound = BoundArguments(fn_signature, dict(arguments))
    bound.apply_defaults()
    # BoundArguments alone does not validate missing required values.
    validated = fn_signature.bind(*bound.args, **bound.kwargs)
    validated.apply_defaults()
    return validated


def _register_compensation(client, name, function):
    registered = getattr(client, "_seata_compensation_bindings", None)
    if registered is None:
        registered = client._seata_compensation_bindings = {}
    if name in registered:
        previous, execute = registered[name]
        if previous is not function:
            raise ValueError(f"compensation callback name collision: {name}")
        current = getattr(client, "current_transaction", None)
        scoped = getattr(client, "_tx_callbacks", {}).get(current.xid, {}) if current else {}
        existing = scoped.get(name) or getattr(client, "_callbacks", {}).get(name)
        existing_function = getattr(existing, "function", existing)
        if (
            existing is not None
            and existing_function is not function
            and existing_function is not execute
        ):
            raise ValueError(f"compensation callback name is already registered: {name}")
        client.register_callback(name, execute, takes_mapping=True)
        return execute
    callbacks = getattr(client, "_callbacks", {})
    existing = callbacks.get(name)
    if existing is not None and getattr(existing, "function", existing) is not function:
        raise ValueError(f"compensation callback name is already registered: {name}")
    fn_signature = signature(function)

    async def execute(arguments):
        bound = _bind_mapping(fn_signature, arguments)
        return await client._call_python(function, *bound.args, **bound.kwargs)

    client.register_callback(name, execute, takes_mapping=True)
    registered[name] = (function, execute)
    return execute


def transactional_tool(
    client, function=None, *, name=None, spec=None, compensate_fn=None, **options
):
    def decorate(fn):
        tool_name = name or fn.__name__
        if spec is not None and options:
            raise ValueError("provide a ToolSpec or classification options, not both")
        configuration = dict(options)
        compensation_name = None
        compensation_function = None
        if compensate_fn is not None:
            if not callable(compensate_fn):
                raise TypeError("compensate_fn must be callable")
            compensation_function = inspect.unwrap(compensate_fn)
            identity = "\0".join(
                (
                    tool_name,
                    getattr(
                        compensation_function, "__module__", type(compensation_function).__module__
                    ),
                    getattr(
                        compensation_function,
                        "__qualname__",
                        type(compensation_function).__qualname__,
                    ),
                )
            )
            compensation_name = (
                spec.compensate_tool_name if spec else configuration.get("compensate_tool_name")
            ) or "__seata_comp_" + hashlib.sha256(identity.encode()).hexdigest()[:24]
            if compensation_name == tool_name:
                raise ValueError("forward and compensation callbacks must have different names")
            inferred = infer_compensation(
                fn,
                compensation_function,
                arg_overrides=(
                    spec.compensate_arg_cel if spec else configuration.get("compensate_arg_cel")
                ),
                resource_id_extractor_cel=(
                    spec.resource_id_extractor_cel
                    if spec
                    else configuration.get("resource_id_extractor_cel", "")
                ),
            )
            inferred_fields = {
                "compensate_tool_name": compensation_name,
                "compensate_arg_cel": inferred.compensate_arg_cel,
                "resource_id_extractor_cel": inferred.resource_id_extractor_cel,
            }
            if spec:
                tool_spec = replace(spec, **inferred_fields)
            else:
                configuration.update(inferred_fields)
                tool_spec = ToolSpec(**configuration)
            if tool_spec.level != SideEffectLevel.L2_SAGA_API:
                raise ValueError("compensate_fn requires L2_SAGA_API classification")
        else:
            tool_spec = spec or ToolSpec(**configuration)
        schema_mock = None
        if (
            tool_spec.level == SideEffectLevel.L3_DEFERRED_TCC
            and not tool_spec.custom_mock_receipt_json
        ):
            schema_mock = schema_mock_for_function(fn)
            if schema_mock is not None:
                tool_spec = replace(tool_spec, custom_mock_receipt_json=schema_mock.receipt_json)
        fn_signature = signature(fn)

        async def execute(arguments):
            bound = _bind_mapping(fn_signature, arguments)
            return await client._call_python(fn, *bound.args, **bound.kwargs)

        # Infer and validate everything before mutating the callback registry.
        if compensation_function is not None:
            _register_compensation(client, compensation_name, compensation_function)
        client.register_callback(tool_name, execute, takes_mapping=True)

        async def execute_async(*args, **kwargs):
            bound = fn_signature.bind(*args, **kwargs)
            bound.apply_defaults()
            if compensation_function is not None:
                _register_compensation(client, compensation_name, compensation_function)
            extras = (
                {"staged_result_transform": schema_mock.restore_staged}
                if schema_mock is not None
                else {}
            )
            return await client.execute_tool(
                tool_name, dict(bound.arguments), tool_spec, executor=execute, **extras
            )

        if inspect.iscoroutinefunction(fn):

            @wraps(fn)
            async def wrapped(*args, **kwargs):
                return await execute_async(*args, **kwargs)
        else:

            @wraps(fn)
            def wrapped(*args, **kwargs):
                def factory():
                    return execute_async(*args, **kwargs)

                dispatch = getattr(client, "_dispatch_tool", None)
                return dispatch(factory) if dispatch is not None else factory()

        wrapped.__seata_tool_spec__ = tool_spec
        wrapped.__seata_tool_name__ = tool_name
        wrapped.__seata_execute_async__ = execute_async
        wrapped.__seata_return_transform__ = schema_mock.restore_staged if schema_mock else None
        return wrapped

    return decorate(function) if function is not None else decorate
