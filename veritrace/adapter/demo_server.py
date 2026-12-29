"""The demo tools behind the token-checking adapter, served over stdio.

Role in the invention: the tool-side half of the demo. Same simulated tools as
``veritrace.gateway.demo_tools``, but none of them runs without a valid execution token.

    python -m veritrace.adapter.demo_server --keys keys --adapter adapter-1 --db adapter.db
"""

from __future__ import annotations

import argparse
from pathlib import Path

import anyio
from mcp import Client
from mcp.server.stdio import stdio_server

from veritrace.adapter.mcp_server import build_guarded_server
from veritrace.adapter.tool_adapter import ToolAdapter
from veritrace.gateway.demo_tools import build_demo_server
from veritrace.pki import TrustStore
from veritrace.pki.identity import ROLE_TOOL
from veritrace.pki.keys import load_named_identity
from veritrace.record.receipt_store import ReceiptStore

TOOL_NAMES = ["read_file", "send_email", "list_files"]


async def serve(args: argparse.Namespace) -> None:
    keys = Path(args.keys)
    identity = load_named_identity(keys, ROLE_TOOL, args.adapter)
    with ReceiptStore(Path(args.db)) as store:
        adapter = ToolAdapter(identity, TrustStore.from_keys_dir(keys), store)
        async with Client(build_demo_server()) as inner:
            server = build_guarded_server(adapter, inner, TOOL_NAMES)
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m veritrace.adapter.demo_server")
    parser.add_argument("--keys", default="keys")
    parser.add_argument("--adapter", required=True, help="tool identity name, e.g. adapter-1")
    parser.add_argument("--db", required=True, help="claims and receipts database")
    anyio.run(serve, parser.parse_args(argv))


if __name__ == "__main__":
    main()
