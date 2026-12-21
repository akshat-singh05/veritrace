"""A tiny MCP tool server for demos and tests. It does nothing real.

Role in the invention: stands in for "the agent's tools" behind the proxy. Three tools:
``read_file``, ``send_email`` and ``list_files``. Nothing is read from disk and no email is sent.
If the environment variable ``VERITRACE_DEMO_EFFECTS`` names a file, each *executed* call
appends one line to it, which lets a test or demo prove that a blocked call never ran.

    python -m veritrace.gateway.demo_tools        # serves MCP over stdio
"""

from __future__ import annotations

import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer


def _effect(line: str) -> None:
    target = os.environ.get("VERITRACE_DEMO_EFFECTS")
    if target:
        with Path(target).open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def build_demo_server(name: str = "demo-tools") -> MCPServer:
    """Build the demo tool server."""
    server = MCPServer(name)

    @server.tool()
    def read_file(path: str) -> str:
        """Read a file (simulated)."""
        _effect(f"read_file {path}")
        return f"[simulated contents of {path}]"

    @server.tool()
    def send_email(to: str, body: str) -> str:
        """Send an email (simulated; nothing is sent)."""
        _effect(f"send_email {to}")
        return f"[simulated email sent to {to}]"

    @server.tool()
    def list_files(directory: str) -> str:
        """List a directory (simulated)."""
        _effect(f"list_files {directory}")
        return f"[simulated listing of {directory}]"

    return server


if __name__ == "__main__":
    build_demo_server().run("stdio")
