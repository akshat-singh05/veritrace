"""Check the record store against the anchored roots, and prove one record's inclusion.

Role in the invention (element 5): the only check that can show that the newest records were
removed, because the anchor remembers how many there were.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from veritrace.anchor.log import ANCHOR_DOMAIN, Anchor, leaves_of, read_lines
from veritrace.anchor.merkle import inclusion_proof, root, verify_inclusion
from veritrace.auditor.verifier import Finding, Report
from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import ROLE_ENFORCER, PkiError, cert_public_key
from veritrace.pki.trust import TrustStore
from veritrace.record.schema import GENESIS_HASH
from veritrace.record.signing import message_is_valid
from veritrace.record.store import RecordStore


def load_anchors(path: Path, trust: TrustStore) -> tuple[list[Anchor], list[Finding]]:
    """Parse and authenticate the anchor log; stops at the first entry that cannot be trusted."""
    anchors: list[Anchor] = []
    findings: list[Finding] = []
    prev_hash, next_seq = GENESIS_HASH, 0
    for index, line in enumerate(read_lines(path)):
        try:
            obj = json.loads(line)
            if canonical_json(obj) != line:
                raise ValueError("not canonical JSON")
            anchor = Anchor.model_validate(obj)
            cert = trust.lookup(anchor.submitter_cert_id, (ROLE_ENFORCER,), anchor.timestamp)
            if not message_is_valid(ANCHOR_DOMAIN, anchor.to_dict(), cert_public_key(cert)):
                raise ValueError("signature does not verify")
        except (ValueError, ValidationError, PkiError) as exc:
            findings.append(Finding(None, "anchor_invalid", f"anchor {index}: {exc}"))
            break
        linked = anchor.prev_anchor_hash == prev_hash and anchor.batch == index
        if not linked or anchor.first_seq != next_seq:
            findings.append(Finding(None, "anchor_chain", f"anchor {index} does not follow on"))
            break
        anchors.append(anchor)
        prev_hash, next_seq = sha256_hex(line), anchor.first_seq + anchor.size
    return anchors, findings


def verify_anchors(store: RecordStore, path: Path, trust: TrustStore) -> Report:
    """Every anchored batch must still be in the store, unchanged."""
    anchors, findings = load_anchors(path, trust)
    report = Report(findings=findings)
    for anchor in anchors:
        leaves = leaves_of(store, anchor.first_seq, anchor.size)
        report.records_checked += len(leaves)
        if len(leaves) < anchor.size:
            report.findings.append(
                Finding(
                    anchor.first_seq + len(leaves),
                    "anchored_record_missing",
                    f"batch {anchor.batch} anchored {anchor.size} records, found {len(leaves)}",
                )
            )
        elif root(leaves).hex() != anchor.root:
            report.findings.append(
                Finding(anchor.first_seq, "anchor_root", f"batch {anchor.batch} was altered")
            )
    return report


def prove(store: RecordStore, path: Path, trust: TrustStore, seq: int) -> dict[str, Any]:
    """An inclusion proof for record ``seq`` against its anchored root."""
    anchors, findings = load_anchors(path, trust)
    for anchor in anchors:
        if anchor.first_seq <= seq < anchor.first_seq + anchor.size:
            leaves = leaves_of(store, anchor.first_seq, anchor.size)
            if len(leaves) != anchor.size:
                raise ValueError("records of this batch are missing")
            index = seq - anchor.first_seq
            return {
                "seq": seq,
                "batch": anchor.batch,
                "index": index,
                "size": anchor.size,
                "path": [h.hex() for h in inclusion_proof(leaves, index)],
                "root": anchor.root,
            }
    reason = findings[0].detail if findings else "not anchored yet"
    raise ValueError(f"no proof for seq {seq}: {reason}")


def check_proof(record_bytes: bytes, proof: dict[str, Any], anchored_root: str) -> bool:
    """Check a proof with only the record, the proof and the root from the anchor."""
    return verify_inclusion(
        bytes.fromhex(sha256_hex(record_bytes)),
        proof["index"],
        proof["size"],
        [bytes.fromhex(h) for h in proof["path"]],
        bytes.fromhex(anchored_root),
    )
