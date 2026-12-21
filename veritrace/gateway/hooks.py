"""Agent-framework hooks: wrap an agent's own tools so every call goes through the interceptor.

Role in the invention: the same enforcement point as the MCP proxy, for agents that call Python
functions directly instead of MCP servers.

* ``guard_callable``: framework-neutral. Wraps any function; a blocked call raises ``ToolBlocked``.
* ``guard_langchain_tools``: wraps LangChain tools. A blocked call raises LangChain's
  ``ToolException`` and the tool is built with ``handle_tool_error=True``, so the agent receives
  the block message as the tool's output and can react to it, instead of crashing the run.

``langchain-core`` is imported only inside ``guard_langchain_tools`` and is not a runtime
dependency of this project (it is a dev/test dependency only, because it brings MPL-2.0
transitive packages; see invention-log D-027). Install it yourself to use that hook.
"""

from __future__ import annotations

import functools
import importlib
from collections.abc import Callable, Iterable
from typing import Any, TypeVar

from veritrace.gateway.interceptor import Interceptor, ToolBlocked

R = TypeVar("R")


def guard_callable(
    interceptor: Interceptor, tool_name: str, fn: Callable[..., R]
) -> Callable[..., R]:
    """Return ``fn`` wrapped so it only runs after an ALLOW decision has been recorded.

    Only keyword arguments are accepted: positional arguments have no names for the policy.
    """

    @functools.wraps(fn)
    def guarded(**kwargs: Any) -> R:
        _, result = interceptor.call(tool_name, kwargs, lambda: fn(**kwargs))
        return result

    return guarded


def guard_langchain_tools(tools: Iterable[Any], interceptor: Interceptor) -> list[Any]:
    """Return LangChain ``StructuredTool`` copies of ``tools`` that enforce the policy."""
    try:
        lc_tools = importlib.import_module("langchain_core.tools")
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError("guard_langchain_tools needs 'langchain-core' installed") from exc

    guarded: list[Any] = []
    for tool in tools:
        name = tool.name

        def run(_tool: Any = tool, _name: str = name, **kwargs: Any) -> Any:
            try:
                _, result = interceptor.call(_name, kwargs, lambda: _tool.invoke(kwargs))
            except ToolBlocked as blocked:
                raise lc_tools.ToolException(str(blocked)) from blocked
            return result

        guarded.append(
            lc_tools.StructuredTool(
                name=name,
                description=tool.description,
                args_schema=tool.args_schema,
                func=run,
                handle_tool_error=True,
            )
        )
    return guarded
