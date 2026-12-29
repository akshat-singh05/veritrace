"""Run the dashboard.

    python -m veritrace.dashboard [--data data/dashboard] [--port 8700]

Opens nothing by itself: it prints a local address that carries the session token after ``#``
(the part of an address a browser does not send to any server).
"""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path

import uvicorn

from veritrace.dashboard.app import create_app
from veritrace.dashboard.world import DemoWorld


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m veritrace.dashboard")
    parser.add_argument("--data", default="data/dashboard", help="demo keys and logs")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="listen address; only change it inside a container whose port is published locally",
    )
    parser.add_argument("--port", type=int, default=8700)
    args = parser.parse_args(argv)
    token = os.environ.get("VERITRACE_DASHBOARD_TOKEN") or secrets.token_urlsafe(24)
    world = DemoWorld(Path(args.data))
    print(f"VeriTrace dashboard: http://127.0.0.1:{args.port}/#token={token}", flush=True)
    try:
        uvicorn.run(create_app(world, token), host=args.host, port=args.port, log_level="warning")
    finally:
        world.close()


if __name__ == "__main__":
    main()
