"""Generate DEMO keys and certificates.

Role in the invention: the prototype's key setup. Everything it writes lands under ``./keys``,
which is git-ignored. These are throwaway demo keys, unencrypted, for local testing only.

    python -m veritrace.pki init-demo [--dir keys] [--force]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veritrace.pki.ca import LocalCA
from veritrace.pki.identity import ROLE_AGENT, ROLE_APPROVER, ROLE_ENFORCER, ROLE_TOOL
from veritrace.pki.keys import save_identity

DEMO_IDENTITIES = (
    (ROLE_ENFORCER, "enforcer-1"),
    (ROLE_AGENT, "agent-1"),
    (ROLE_AGENT, "agent-2"),
    (ROLE_TOOL, "adapter-1"),
    (ROLE_APPROVER, "approver-1"),
)


def init_demo(keys_dir: Path, *, force: bool = False) -> dict[str, str]:
    """Create a CA and the demo identities. Returns ``{role-name: cert_id}``."""
    if (keys_dir / "ca").exists() and not force:
        raise FileExistsError(f"{keys_dir / 'ca'} already exists; use --force to replace it")
    ca = LocalCA.create()
    save_identity(keys_dir, ca.identity)
    out = {f"ca-{ca.identity.name}": ca.identity.cert_id}
    for role, name in DEMO_IDENTITIES:
        identity = ca.issue(role, name)
        save_identity(keys_dir, identity)
        out[f"{role}-{name}"] = identity.cert_id
    return out


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns a process exit code."""
    parser = argparse.ArgumentParser(prog="python -m veritrace.pki")
    sub = parser.add_subparsers(dest="cmd", required=True)
    demo = sub.add_parser("init-demo", help="write a demo CA and identities (unencrypted keys!)")
    demo.add_argument("--dir", default="keys")
    demo.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        ids = init_demo(Path(args.dir), force=args.force)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote demo keys under {args.dir}/ (git-ignored; DEMO ONLY, never reuse)")
    for label, cid in ids.items():
        print(f"  {label:<24} {cid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
