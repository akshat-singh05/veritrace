"""MCP proxy: an MCP server that fronts another MCP server and enforces the policy.

Role in the invention (the interception point of elements 1 and 2): the agent connects to this
proxy as if it were the real tool server. ``tools/list`` is passed through. Every ``tools/call``
goes through ``Interceptor.decide`` first; the upstream tool is called only if the verdict is
ALLOW and the signed record is already stored. Everything else (DENY, ESCALATE, any enforcement
error) is answered with an MCP error result and never reaches the upstream server.

Honest limit (Phase 3): the proxy is the only thing stopping a caller that talks to the upstream
server directly. Phase 4 closes that by making the tool side demand an execution token.

Requires the ``mcp`` package (MIT). Imported lazily by ``veritrace.gateway.__main__`` so the
auditor and the rest of the system do not depend on it.
"""

from __future__ import annotations

import logging
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server import Server

from veritrace.gateway.interceptor import Interceptor, Outcome

log = logging.getLogger("veritrace.gateway")

META_KEY = "veritrace"
TOKEN_META = "veritrace/token"


def _meta(outcome: Outcome) -> dict[str, Any]:
    info: dict[str, Any] = {"allowed": outcome.allowed}
    if outcome.verdict is not None:
        info["verdict"] = outcome.verdict.value
    if outcome.seq is not None:
        info["seq"] = outcome.seq
        info["record_hash"] = outcome.record_hash
    return {META_KEY: info}


def _error_result(text: str, outcome: Outcome) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)], is_error=True, meta=_meta(outcome)
    )


def build_proxy(
    upstream: Client, interceptor: Interceptor, *, name: str = "veritrace-proxy"
) -> Server[Any]:
    """Build the proxy server around a connected upstream client and an interceptor."""

    async def on_list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
        tools: list[types.Tool] = []
        cursor: str | None = None
        while True:
            page = await upstream.list_tools(cursor=cursor)
            tools.extend(page.tools)
            cursor = page.next_cursor
            if not cursor:
                return types.ListToolsResult(tools=tools)

    async def on_call_tool(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        # The decision and its signed record come first; nothing below runs unless both exist.
        outcome = interceptor.decide(params.name, params.arguments)
        if not outcome.allowed:
            return _error_result(outcome.message(), outcome)
        try:
            # The agent's own _meta is never forwarded: only the gateway's token is sent.
            meta: Any = {TOKEN_META: outcome.token} if outcome.token else None
            result = await upstream.call_tool(params.name, params.arguments, meta=meta)
        except Exception as exc:  # the decision stands (and is recorded); the tool itself failed
            log.error("upstream tool %r failed after an ALLOW: %s", params.name, exc)
            return _error_result("VeriTrace: the tool failed after being allowed", outcome)
        return result.model_copy(update={"meta": {**(result.meta or {}), **_meta(outcome)}})

    return Server(name, on_list_tools=on_list_tools, on_call_tool=on_call_tool)
