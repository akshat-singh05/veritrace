"""The auditor's command line.

Role in the invention (element 5): everything an outside party needs is the CA certificate
folder, the policy file, the logs and the anchor file. Nothing here imports enforcement code.

    python -m veritrace.auditor verify-all     --db r.db --policy p --keys keys
    python -m veritrace.auditor verify-record 7 --db r.db --policy p --keys keys
    python -m veritrace.auditor spot-check --sample 20 --seed 1 --db r.db --policy p --keys keys
    python -m veritrace.auditor match-receipts --db r.db --receipts adapter.db --keys keys
    python -m veritrace.auditor verify-anchors --db r.db --anchors a.jsonl --keys keys
    python -m veritrace.auditor prove 7 --db r.db --anchors a.jsonl --keys keys

Exit code: 0 clean, 1 findings, 2 the audit could not be run.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

from veritrace.auditor.anchors import prove, verify_anchors
from veritrace.auditor.matching import match_receipts
from veritrace.auditor.verifier import Report, Verifier
from veritrace.pki.identity import PkiError
from veritrace.pki.trust import TrustStore
from veritrace.policy import PolicyError, load_policy_file
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.store import RecordStore, StoreError

NEEDS = {
    "verify-all": ("policy",),
    "verify-record": ("policy", "seq"),
    "spot-check": ("policy", "sample", "seed"),
    "match-receipts": ("receipts",),
    "verify-anchors": ("anchors",),
    "prove": ("anchors", "seq"),
}


def spot_check(verifier: Verifier, store: RecordStore, sample: int, seed: int) -> Report:
    """Verify ``sample`` records chosen at random (reproducibly, from ``seed``)."""
    tip = store.tip()
    total = 0 if tip is None else tip.seq + 1
    report = Report()
    for seq in sorted(random.Random(seed).sample(range(total), min(sample, total))):
        one = verifier.verify_record(store, seq)
        report.findings.extend(one.findings)
        report.records_checked += one.records_checked
    return report


def _run(args: argparse.Namespace) -> int:
    trust = TrustStore.from_keys_dir(Path(args.keys))
    with RecordStore(Path(args.db), read_only=True) as store:
        if args.command == "prove":
            print(json.dumps(prove(store, Path(args.anchors), trust, args.seq), indent=2))
            return 0
        if args.command == "match-receipts":
            with ReceiptStore(Path(args.receipts), read_only=True) as receipts:
                report = match_receipts(store, receipts, trust)
        elif args.command == "verify-anchors":
            report = verify_anchors(store, Path(args.anchors), trust)
        else:
            verifier = Verifier(load_policy_file(Path(args.policy)), trust)
            if args.command == "verify-all":
                report = verifier.verify_all(store)
            elif args.command == "verify-record":
                report = verifier.verify_record(store, args.seq)
            else:
                report = spot_check(verifier, store, args.sample, args.seed)
    for f in report.findings:
        print(f"seq {f.seq}  [{f.code}] {f.detail}")
    verdict = "OK" if report.ok else f"FAILED ({len(report.findings)} finding(s))"
    print(f"{args.command}: {verdict}; {report.records_checked} record(s) checked")
    return 0 if report.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m veritrace.auditor")
    parser.add_argument("command", choices=sorted(NEEDS))
    parser.add_argument("seq", nargs="?", type=int)
    parser.add_argument("--db", required=True)
    parser.add_argument("--keys", default="keys", help="folder with the CA and public certificates")
    parser.add_argument("--policy")
    parser.add_argument("--receipts")
    parser.add_argument("--anchors")
    parser.add_argument("--sample", type=int)
    parser.add_argument("--seed", type=int)
    args = parser.parse_args(argv)
    missing = [n for n in NEEDS[args.command] if getattr(args, n) is None]
    if missing:
        parser.error(f"{args.command} needs: {', '.join(missing)}")
    if args.anchors and not Path(args.anchors).exists():
        print(f"error: no anchor log at {args.anchors}", file=sys.stderr)
        return 2
    try:
        return _run(args)
    except (PkiError, PolicyError, StoreError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
