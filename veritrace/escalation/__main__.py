"""Approver command line.

Role in the invention (element 4): the human's side of escalation. The approver sees the exact
tool and arguments, and signing happens here, with the approver's own key.

    python -m veritrace.escalation list --db approvals.db
    python -m veritrace.escalation approve <id> --db approvals.db --keys keys --approver approver-1
    python -m veritrace.escalation reject <id> --db approvals.db
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veritrace.escalation.queue import PENDING, ApprovalQueue, QueueError
from veritrace.escalation.service import ApprovalError, approve, reject
from veritrace.pki.identity import ROLE_APPROVER, PkiError
from veritrace.pki.keys import load_named_identity


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m veritrace.escalation")
    parser.add_argument("command", choices=["list", "approve", "reject"])
    parser.add_argument("request_id", nargs="?")
    parser.add_argument("--db", required=True, help="approval queue database")
    parser.add_argument("--keys", default="keys")
    parser.add_argument("--approver", help="approver identity name, e.g. approver-1")
    args = parser.parse_args(argv)
    if args.command != "list" and not args.request_id:
        parser.error("this command needs a request id")
    if args.command == "approve" and not args.approver:
        parser.error("approve needs --approver")
    if not Path(args.db).exists():
        print(f"no approval queue at {args.db}", file=sys.stderr)
        return 1
    try:
        with ApprovalQueue(Path(args.db)) as queue:
            if args.command == "list":
                for r in queue.with_status(PENDING):
                    print(f"{r.id}  {r.tool}  {r.args}")
            elif args.command == "reject":
                reject(queue, args.request_id)
                print(f"rejected {args.request_id}")
            else:
                who = load_named_identity(Path(args.keys), ROLE_APPROVER, args.approver)
                approve(queue, args.request_id, who)
                print(f"approved {args.request_id}; the agent can retry the same call")
    except (ApprovalError, QueueError, PkiError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
