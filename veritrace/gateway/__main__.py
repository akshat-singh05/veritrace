"""Command line: run the MCP proxy in front of another MCP server over stdio.

Role in the invention: the deployable enforcement point. An agent host (for example Claude
Desktop or any MCP client) is configured to launch this command instead of the real tool server.

    python -m veritrace.gateway proxy --keys keys --enforcer enforcer-1 --agent agent-1 \\
        --policy policies/email/no_exfiltration.policy --db records.db \\
        [--env NAME ...] -- python -m veritrace.gateway.demo_tools

Fail closed at startup too: a missing key, wrong policy for an existing chain, or unreadable
store stops the proxy before it exposes any tool.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server

from veritrace.escalation.queue import ApprovalQueue
from veritrace.gateway.interceptor import Escalations, Interceptor
from veritrace.gateway.mcp_proxy import build_proxy
from veritrace.gateway.tokens import TokenIssuer
from veritrace.pki import TrustStore
from veritrace.pki.identity import ROLE_AGENT, ROLE_ENFORCER, ROLE_TOOL, cert_id
from veritrace.pki.keys import load_certificate, load_named_identity
from veritrace.policy import load_policy_file
from veritrace.record import RecordStore
from veritrace.record.recorder import Recorder


async def serve(args: argparse.Namespace) -> None:
    """Start the proxy; returns when the agent disconnects."""
    keys = Path(args.keys)
    enforcer = load_named_identity(keys, ROLE_ENFORCER, args.enforcer)
    agent_cert = load_certificate(keys / "identities" / f"{ROLE_AGENT}-{args.agent}.cert.pem")
    policy = load_policy_file(Path(args.policy))
    # The upstream server gets only a safe default environment plus the variables named with
    # --env, so the proxy's own environment (keys paths, API keys) is not handed to the tools.
    forwarded = {name: os.environ[name] for name in args.env if name in os.environ}
    upstream = StdioServerParameters(
        command=args.upstream[0], args=list(args.upstream[1:]), env=forwarded or None
    )
    with RecordStore(Path(args.db)) as store:
        issuer = None
        if args.adapter:
            adapter_cert = load_certificate(
                keys / "identities" / f"{ROLE_TOOL}-{args.adapter}.cert.pem"
            )
            issuer = TokenIssuer(enforcer, cert_id(adapter_cert))
        desk = None
        if args.approvals:
            desk = Escalations(ApprovalQueue(Path(args.approvals)), TrustStore.from_keys_dir(keys))
        interceptor = Interceptor(
            Recorder(store, policy, enforcer), cert_id(agent_cert), issuer, desk
        )
        async with Client(upstream) as upstream_client:
            server = build_proxy(upstream_client, interceptor)
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m veritrace.gateway")
    sub = parser.add_subparsers(dest="command", required=True)
    proxy = sub.add_parser("proxy", help="run the enforcing MCP proxy over stdio")
    proxy.add_argument("--keys", default="keys", help="keys directory (default: keys)")
    proxy.add_argument("--enforcer", required=True, help="enforcer identity name, e.g. enforcer-1")
    proxy.add_argument("--agent", required=True, help="agent identity name, e.g. agent-1")
    proxy.add_argument("--policy", required=True, help="policy file")
    proxy.add_argument("--db", required=True, help="record store (SQLite) path")
    proxy.add_argument(
        "--adapter", help="tool identity to issue execution tokens for, e.g. adapter-1"
    )
    proxy.add_argument("--approvals", help="approval queue database for ESCALATE verdicts")
    proxy.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="pass this environment variable on to the upstream server (repeatable)",
    )
    proxy.add_argument("upstream", nargs=argparse.REMAINDER, help="-- command of the real server")
    args = parser.parse_args(argv)
    if args.upstream and args.upstream[0] == "--":
        args.upstream = args.upstream[1:]
    if not args.upstream:
        parser.error("give the upstream server command after '--'")
    try:
        anyio.run(serve, args)
    except Exception as exc:  # fail closed at startup: report and exit non-zero
        print(f"veritrace proxy failed to start: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
