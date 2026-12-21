"""Command line: check a policy, or replay a trace through it.

Role in the invention: a demo and debugging aid for element 1. It prints, for every event of a
JSON-lines trace, the verdict, matched rules and state digest, so a reviewer can watch the
monitor's state evolve.

    python -m veritrace.policy check policies/email/no_exfiltration.policy
    python -m veritrace.policy replay policies/email/no_exfiltration.policy trace.jsonl

A trace line looks like ``{"tool": "read_file", "args": {"path": "customers/a.csv"}}``;
add ``"kind": "approval"`` (and ``"tool": "approval"``) for an approval event.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from veritrace.policy import Event, Monitor, PolicyError, load_policy_file


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns a process exit code (non-zero on any error: fail closed)."""
    parser = argparse.ArgumentParser(prog="python -m veritrace.policy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check", help="parse and compile a policy; print its hash")
    check.add_argument("policy")
    replay = sub.add_parser("replay", help="run a JSONL trace through a policy")
    replay.add_argument("policy")
    replay.add_argument("trace")
    args = parser.parse_args(argv)
    try:
        policy = load_policy_file(args.policy)
        if args.cmd == "check":
            print(f"ok: {len(policy.rules)} rule(s), {len(policy.kinds)} state slot(s)")
            print(f"policy_hash: {policy.policy_hash}")
            print(f"max serialized state: {policy.max_state_bytes()} bytes")
            return 0
        monitor = Monitor(policy)
        state = monitor.initial_state()
        lines = Path(args.trace).read_text(encoding="utf-8").splitlines()
        for number, line in enumerate((x for x in lines if x.strip()), start=1):
            event = Event.from_dict(json.loads(line))
            result = monitor.step(state, event)
            state = result.state
            rules = ",".join(result.decision.matched_rules) or "-"
            print(
                f"{number:>3} {event.tool:<16} {result.decision.verdict.value:<8} "
                f"rules={rules} state={state.digest()[:12]}"
            )
        return 0
    except (PolicyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
