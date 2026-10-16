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

"""Typed L3 staged receipts whose identifiers bind to real commit results.

Only string fields can hold symbolic references. Unsupported required numeric
fields and constrained string IDs fail during decoration, before any tool can
execute. No model constructors, validators, or default factories run while a
receipt schema is being inferred.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import re
import types
from typing import (
    Annotated,
    Any,
    NotRequired,
    Required,
    Union,
    get_args,
    get_origin,
    get_type_hints,
    is_typeddict,
)

SYMBOLIC_PREFIX = "__seata_ref://branch_{{branch_id}}/"
_MISSING = object()
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class SchemaMockError(ValueError):
    """The annotated schema cannot honestly represent a staged receipt."""


def _model_kind(annotation):
    if not isinstance(annotation, type):
        return None
    if dataclasses.is_dataclass(annotation):
        return "dataclass"
    if is_typeddict(annotation) or (
        type(annotation).__name__ == "_TypedDictMeta"
        and hasattr(annotation, "__required_keys__")
        and hasattr(annotation, "__optional_keys__")
    ):
        return "typeddict"
    if hasattr(annotation, "model_fields") and callable(
        getattr(annotation, "model_validate", None)
    ):
        if getattr(annotation, "__pydantic_root_model__", False):
            raise SchemaMockError("Pydantic root models require an explicit staged receipt")
        return "pydantic"
    return None


def _hints(annotation):
    try:
        return get_type_hints(annotation, include_extras=True)
    except (NameError, TypeError) as exc:
        raise SchemaMockError("return schema annotations must be resolvable") from exc


def _unwrap(annotation):
    metadata = []
    while get_origin(annotation) in (Annotated, Required, NotRequired):
        args = get_args(annotation)
        if get_origin(annotation) is Annotated:
            metadata.extend(args[1:])
        annotation = args[0]
    if get_origin(annotation) in (Union, types.UnionType):
        choices = [value for value in get_args(annotation) if value is not type(None)]
        if len(choices) == 1:
            annotation, nested = _unwrap(choices[0])
            metadata.extend(nested)
    return annotation, metadata


def _fields(annotation):
    kind = _model_kind(annotation)
    if kind == "pydantic":
        for name, field in annotation.model_fields.items():
            if field.exclude:
                raise SchemaMockError("excluded Pydantic fields require an explicit staged receipt")
            alias = field.serialization_alias or field.alias or name
            validation_alias = field.validation_alias
            if validation_alias is not None and not isinstance(validation_alias, str):
                raise SchemaMockError(
                    "complex Pydantic validation aliases require an explicit mock"
                )
            if validation_alias not in (None, alias):
                raise SchemaMockError(
                    "different validation/serialization aliases need an explicit mock"
                )
            default = field.default if not field.is_required() else _MISSING
            if field.default_factory is not None:
                raise SchemaMockError("default factories require an explicit staged receipt")
            yield name, alias, field.annotation, default, field.metadata
    elif kind == "dataclass":
        hints = _hints(annotation)
        for field in dataclasses.fields(annotation):
            if not field.init:
                raise SchemaMockError(
                    "non-init dataclass fields require an explicit staged receipt"
                )
            if field.default_factory is not dataclasses.MISSING:
                raise SchemaMockError("default factories require an explicit staged receipt")
            default = field.default if field.default is not dataclasses.MISSING else _MISSING
            yield field.name, field.name, hints[field.name], default, ()
    elif kind == "typeddict":
        hints = _hints(annotation)
        required = annotation.__required_keys__
        for name, hint in hints.items():
            # Required/NotRequired remain authoritative with postponed
            # annotations, where __required_keys__ alone can be inaccurate.
            origin = get_origin(hint)
            if origin is NotRequired or (origin is not Required and name not in required):
                continue
            yield name, name, hint, _MISSING, ()


def _json_default(value):
    if type(value) not in (str, int, float, bool, list, tuple, dict, type(None)):
        raise SchemaMockError("schema defaults must be JSON values")
    try:
        # This also copies mutable defaults without invoking user hooks.
        return json.loads(json.dumps(value, allow_nan=False))
    except (ValueError, TypeError, RecursionError) as exc:
        raise SchemaMockError("schema defaults must be finite JSON values") from exc


def _template(annotation, path, default=_MISSING, metadata=(), depth=0, budget=None):
    if budget is None:
        budget = [2048]
    budget[0] -= 1
    if budget[0] < 0:
        raise SchemaMockError("return schema exceeds 2048 nodes")
    if depth > 32:
        raise SchemaMockError("return schema exceeds 32 nesting levels")
    annotation, extra = _unwrap(annotation)
    metadata = tuple(metadata) + tuple(extra)
    field_name = path.rsplit(".", 1)[-1].lower()
    identifier = field_name in ("id", "uid", "resource_id") or field_name.endswith("_id")
    if identifier and annotation is not str and not _model_kind(annotation):
        raise SchemaMockError(f"numeric or non-string identifier at {path} cannot hold a reference")
    if annotation is str:
        if default is not _MISSING and not identifier:
            return _json_default(default)
        if metadata:
            raise SchemaMockError(f"constrained symbolic string at {path} needs an explicit mock")
        return SYMBOLIC_PREFIX + path
    if _model_kind(annotation):
        if default is not _MISSING:
            return _json_default(default)
        result = {}
        for _, alias, hint, value, constraints in _fields(annotation):
            if not _FIELD.fullmatch(alias) or alias == "_seata_staged":
                raise SchemaMockError("symbolic schema fields require simple JSON field names")
            result[alias] = _template(
                hint, f"{path}.{alias}", value, constraints, depth + 1, budget
            )
            if len(result) > 256:
                raise SchemaMockError("return schema exceeds 256 fields")
        return result
    if default is not _MISSING:
        return _json_default(default)
    raise SchemaMockError(
        f"required {annotation!r} at {path} cannot hold a symbolic string; "
        "use string IDs, a Python default, or an explicit staged receipt"
    )


def _restore(annotation, value):
    annotation, _ = _unwrap(annotation)
    if value is None:
        return None
    kind = _model_kind(annotation)
    if kind == "pydantic":
        return annotation.model_validate(value)
    if kind in ("dataclass", "typeddict"):
        if not isinstance(value, dict):
            raise SchemaMockError("staged object receipt must be a JSON object")
        arguments = {}
        for name, alias, hint, default, _ in _fields(annotation):
            if alias in value:
                arguments[name] = _restore(hint, value[alias])
            elif default is _MISSING:
                raise SchemaMockError(f"staged receipt lacks required field {alias}")
        return annotation(**arguments) if kind == "dataclass" else arguments
    origin = get_origin(annotation)
    arguments = get_args(annotation)
    if origin is list:
        return [_restore(arguments[0], item) for item in value]
    if origin is tuple:
        if len(arguments) == 2 and arguments[1] is Ellipsis:
            return tuple(_restore(arguments[0], item) for item in value)
        return tuple(_restore(hint, item) for hint, item in zip(arguments, value, strict=True))
    if annotation is tuple:
        return tuple(value)
    if origin is dict:
        return {key: _restore(arguments[1], item) for key, item in value.items()}
    if annotation is str and not isinstance(value, str) and value is not None:
        raise SchemaMockError("staged string field has an incompatible JSON type")
    return value


@dataclasses.dataclass(frozen=True)
class SchemaMock:
    return_annotation: Any
    receipt_json: str

    def restore_staged(self, value):
        """Construct the annotated object only for an authoritative staged PRE."""
        if not isinstance(value, dict) or value.get("_seata_staged") is not True:
            raise SchemaMockError("typed mock requires a daemon staged receipt")
        value = {key: item for key, item in value.items() if key != "_seata_staged"}
        return _restore(self.return_annotation, value)


def make_schema_mock(return_annotation) -> SchemaMock | None:
    """Return a template for structured annotations, or None for legacy results."""
    annotation, _ = _unwrap(return_annotation)
    if _model_kind(annotation) is None:
        return None
    value = _template(return_annotation, "$")
    value["_seata_staged"] = True
    receipt = json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True)
    if len(receipt.encode()) > 65536:
        raise SchemaMockError("staged receipt template exceeds 64 KiB")
    return SchemaMock(return_annotation, receipt)


def schema_mock_for_function(function) -> SchemaMock | None:
    annotation = inspect.signature(function).return_annotation
    if annotation is inspect.Signature.empty:
        return None
    if isinstance(annotation, str):
        try:
            annotation = get_type_hints(
                function,
                localns=inspect.getclosurevars(function).nonlocals,
                include_extras=True,
            )["return"]
        except (NameError, TypeError) as exc:
            raise SchemaMockError("tool return annotation must be resolvable") from exc
    return make_schema_mock(annotation)
