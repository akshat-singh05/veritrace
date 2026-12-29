"""Anchor the record store into the external log.

    python -m veritrace.anchor --db records.db --log anchors.jsonl --keys keys \\
        --enforcer enforcer-1 [--batch 16] [--flush]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veritrace.anchor.log import DEFAULT_BATCH, anchor_pending
from veritrace.pki.identity import ROLE_ENFORCER, PkiError
from veritrace.pki.keys import load_named_identity
from veritrace.record.store import RecordStore, StoreError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m veritrace.anchor")
    parser.add_argument("--db", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--keys", default="keys")
    parser.add_argument("--enforcer", required=True)
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH)
    parser.add_argument("--flush", action="store_true", help="also anchor a partial batch")
    args = parser.parse_args(argv)
    try:
        signer = load_named_identity(Path(args.keys), ROLE_ENFORCER, args.enforcer)
        with RecordStore(Path(args.db), read_only=True) as store:
            new = anchor_pending(
                store, Path(args.log), signer, batch_size=args.batch, flush=args.flush
            )
    except (PkiError, StoreError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for a in new:
        print(f"batch {a.batch}: seq {a.first_seq}..{a.first_seq + a.size - 1} root {a.root[:16]}")
    print(f"{len(new)} batch(es) anchored")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
