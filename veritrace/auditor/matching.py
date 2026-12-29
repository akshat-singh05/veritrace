"""Match the tool adapter's receipts against the enforcer's records.

Role in the invention (element 5): two parties keep separate logs. Comparing them exposes what
either log alone cannot: an execution with no record (bypass or a dropped record), an ALLOW
record with no execution evidence (suppression or an unfinished call), and receipts that
disagree with the decision they cite.
"""

from __future__ import annotations

import json

from pydantic import ValidationError

from veritrace.auditor.verifier import Finding, Report
from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import ROLE_TOOL, PkiError, cert_public_key
from veritrace.pki.trust import TrustStore
from veritrace.record.capability import Receipt, receipt_signature_is_valid
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.store import RecordStore


def _parse_receipt(raw: bytes) -> Receipt:
    obj = json.loads(raw)
    if canonical_json(obj) != raw:
        raise ValueError("receipt bytes are not canonical JSON")
    return Receipt.model_validate(obj)


def match_receipts(records: RecordStore, receipts: ReceiptStore, trust: TrustStore) -> Report:
    """Cross-check the two logs. Run ``verify_all`` as well: this trusts no record on its own."""
    report = Report()
    by_hash: dict[str, tuple[int, dict[str, object], dict[str, object]]] = {}
    for row in records.iter_rows():
        report.records_checked += 1
        try:
            record, event = json.loads(row.record_bytes), json.loads(row.event_bytes)
        except ValueError:
            report.findings.append(Finding(row.seq, "malformed", "unreadable record"))
            continue
        by_hash[sha256_hex(row.record_bytes)] = (row.seq, record, event)

    receipted: set[str] = set()
    for index, raw in enumerate(receipts.iter_raw()):
        try:
            receipt = _parse_receipt(raw)
        except (ValueError, ValidationError) as exc:
            report.findings.append(Finding(None, "receipt_malformed", f"receipt {index}: {exc}"))
            continue
        try:
            cert = trust.lookup(receipt.adapter_cert_id, (ROLE_TOOL,), receipt.timestamp)
            signed = receipt_signature_is_valid(receipt, cert_public_key(cert))
        except PkiError:
            signed = False
        if not signed:
            report.findings.append(
                Finding(receipt.seq, "receipt_signature", f"receipt {index} is not authentic")
            )
            continue
        found = by_hash.get(receipt.record_hash)
        if found is None:
            report.findings.append(
                Finding(
                    receipt.seq,
                    "orphan_receipt",
                    f"'{receipt.tool}' was executed but its record is not in the log",
                )
            )
            continue
        seq, record, event = found
        if receipt.record_hash in receipted:
            report.findings.append(
                Finding(seq, "duplicate_receipt", "one record was executed more than once")
            )
        receipted.add(receipt.record_hash)
        if record.get("verdict") != "ALLOW":
            report.findings.append(
                Finding(seq, "executed_without_allow", "a call that was not allowed was executed")
            )
        if (
            receipt.seq != seq
            or receipt.tool != event.get("tool")
            or receipt.event_digest != record.get("event_digest")
        ):
            report.findings.append(
                Finding(seq, "receipt_mismatch", "executed call differs from the recorded one")
            )

    for record_hash, (seq, record, event) in by_hash.items():
        allowed_call = record.get("verdict") == "ALLOW" and event.get("kind") == "tool_call"
        if allowed_call and record_hash not in receipted:
            report.findings.append(
                Finding(seq, "missing_receipt", "allowed call has no execution receipt")
            )
    return report
