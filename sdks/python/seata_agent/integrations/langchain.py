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

"""Explicit LangChain dispatch for context-dependent SDK tool wrappers.

A plain SDK ``def`` returns a value in sync_transaction and an awaitable in an
async transaction. LangChain must receive an explicit coroutine instead of
guessing that calling convention from inspect.iscoroutinefunction.
"""

from __future__ import annotations

import inspect
from functools import wraps
from typing import get_type_hints

try:
    from langchain_core.tools import StructuredTool
except ImportError as exc:
    raise ImportError("Install seata-agent[langchain] to use LangChain integration") from exc

from ..decorators import ToolSpec
from ..errors import SeataError
from ..sync import sync_scope

__all__ = ["as_langchain_tool"]


def as_langchain_tool(
    function=None,
    *,
    name=None,
    description=None,
    args_schema=None,
    return_direct=False,
    response_format="content",
    parse_docstring=False,
    error_on_invalid_docstring=False,
    **options,
):
    """Expose an SDK-decorated function as a real StructuredTool.

    Apply outside ``@client.tool(...)``. Use ``ainvoke`` within an async SDK
    transaction, or ``invoke`` inside an SDK sync_transaction. This adapter
    opens no transaction itself and performs no registration or connection I/O.
    The original signature, docstring, names and explicitly supplied schemas
    remain available to LangChain's normal validation and tool-call protocol.
    """

    def decorate(fn):
        execute = getattr(fn, "__seata_execute_async__", None)
        if not callable(execute) or not isinstance(
            getattr(fn, "__seata_tool_spec__", None), ToolSpec
        ):
            raise TypeError("as_langchain_tool requires an SDK @client.tool(...) function")
        original = inspect.unwrap(fn)
        try:
            annotations = get_type_hints(
                original,
                localns=inspect.getclosurevars(original).nonlocals,
                include_extras=True,
            )
        except (NameError, TypeError) as exc:
            raise TypeError("LangChain tool annotations must be resolvable") from exc
        original_signature = inspect.signature(original)
        resolved_signature = original_signature.replace(
            parameters=[
                parameter.replace(annotation=annotations.get(key, parameter.annotation))
                for key, parameter in original_signature.parameters.items()
            ],
            return_annotation=annotations.get("return", original_signature.return_annotation),
        )

        @wraps(fn)
        async def execute_async(*args, **kwargs):
            return await execute(*args, **kwargs)

        @wraps(fn)
        def execute_sync(*args, **kwargs):
            scope = sync_scope.get()
            if scope is None:
                # Do not even create a coroutine here: accidental .invoke()
                # under an async owner must fail without an unawaited object.
                raise SeataError(
                    "LangChain .invoke requires an SDK sync_transaction(); "
                    "use .ainvoke inside an async client.transaction()"
                )
            return scope.call(lambda: execute(*args, **kwargs))

        for callback in (execute_sync, execute_async):
            callback.__annotations__ = dict(annotations)
            callback.__signature__ = resolved_signature
        return StructuredTool.from_function(
            func=execute_sync,
            coroutine=execute_async,
            name=name or fn.__seata_tool_name__,
            description=description,
            args_schema=args_schema,
            return_direct=return_direct,
            response_format=response_format,
            parse_docstring=parse_docstring,
            error_on_invalid_docstring=error_on_invalid_docstring,
            **options,
        )

    return decorate(function) if function is not None else decorate
