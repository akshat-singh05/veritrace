"""MCP server-side adapter: an MCP tool server that runs a call only with a valid token.

Role in the invention (element 3, the "MCP server-side adapter" embodiment): the real tools
live *inside* this process (an in-process inner server that nothing else can reach). Every
``tools/call`` must carry an execution token in the request's ``_meta``; the receipt goes
back in the result's ``_meta``. A direct client with no token is refused.
"""

from __future__ import annotations

import logging
from typing import Any

import mcp_types as types
from mcp import Client
from mcp.server import Server

from veritrace.adapter.tool_adapter import Refused, ToolAdapter

log = logging.getLogger("veritrace.adapter")

TOKEN_META = "veritrace/token"
RECEIPT_META = "veritrace/receipt"
REFUSED_META = "veritrace/refused"


def build_guarded_server(
    adapter: ToolAdapter, inner: Client, names: list[str], *, name: str = "veritrace-tools"
) -> Server[Any]:
    """Expose the inner server's tools ``names`` behind ``adapter``."""
    for tool_name in names:
        # Registration marks the tool as known; execution below goes through the inner client.
        adapter.register(tool_name, lambda **_kwargs: None)

    async def on_list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
        listed = await inner.list_tools()
        return types.ListToolsResult(tools=[t for t in listed.tools if t.name in names])

    async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        token = (ctx.meta or {}).get(TOKEN_META)
        try:
            grant = adapter.authorize(params.name, params.arguments, token)
        except Refused as refused:
            log.warning("refused %r: %s", params.name, refused)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"tool adapter refused: {refused}")],
                is_error=True,
                meta={REFUSED_META: refused.code},
            )
        try:
            result = await inner.call_tool(params.name, params.arguments)
        except Exception as exc:
            adapter.complete(grant, "error", type(exc).__name__)
            raise
        receipt = adapter.complete(
            grant,
            "error" if result.is_error else "ok",
            [c.model_dump(mode="json") for c in result.content],
        )
        meta = {**(result.meta or {}), RECEIPT_META: receipt.to_dict()}
        return result.model_copy(update={"meta": meta})

    return Server(name, on_list_tools=on_list_tools, on_call_tool=on_call_tool)
