"""Record and chain verification (invention element 5).

Everything here is *independent* of the enforcer: it trusts only (a) the CA certificate, (b) the
policy it is given, and (c) the bytes it reads. It never imports the recorder, gateway, adapter
or escalation code (``tests/test_boundaries.py`` enforces that).

``verify_record`` checks one record using only that record, its event body, and its immediate
predecessor: constant work however long the chain is. That is the O(1) property. For a record
at position ``seq`` it establishes, in order:

 1. the stored bytes are the canonical JSON of a well-formed record (no byte was altered);
 2. the stored hash column equals the recomputed hash;
 3. position and linkage: ``seq`` and ``prev_record_hash`` fit the predecessor (or genesis);
 4. ``policy_hash`` is the policy the auditor holds;
 5. the enforcer's certificate is trusted, has role enforcer, was valid at ``timestamp``, and its
    Ed25519 signature verifies;
 6. the originating principal's certificate is trusted and has the role that event kind needs;
 7. the event body hashes to ``event_digest``;
 8. ``serialized_prev_state`` is a well-formed state that hashes to ``prev_state_digest``, and
    equals the predecessor's ``next_state_digest`` (or the initial state at genesis);
 9. **replay**: running the policy's transition function on (stored previous state, event)
    reproduces the signed ``verdict`` and ``next_state_digest``.

Check 9 is what makes a signed record more than a signed claim: an enforcer that signs a wrong
verdict or a wrong next state is caught even though its signature is genuine.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import (
    ROLE_AGENT,
    ROLE_APPROVER,
    ROLE_ENFORCER,
    PkiError,
    cert_public_key,
)
from veritrace.pki.trust import TrustStore
from veritrace.policy import Event, Monitor, Policy
from veritrace.policy.events import KIND_APPROVAL
from veritrace.record.approval import Approval, approval_event, approval_signature_is_valid
from veritrace.record.schema import GENESIS_HASH, Record
from veritrace.record.signing import signature_is_valid
from veritrace.record.store import RecordStore, StoredRecord

Attachments = Callable[[str], bytes | None]


@dataclass(frozen=True)
class Finding:
    """One problem found, with a stable machine-readable ``code``."""

    seq: int | None
    code: str
    detail: str


@dataclass
class Report:
    """Outcome of a verification run."""

    findings: list[Finding] = field(default_factory=list)
    records_checked: int = 0

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def codes(self) -> set[str]:
        return {f.code for f in self.findings}


#: Allowed difference between the approver's clock and the enforcer's.
APPROVAL_SKEW_MS = 60_000


def _parse_canonical(raw: bytes) -> Any:
    """Parse JSON and require the bytes to be exactly its RFC 8785 canonical form."""
    obj = json.loads(raw)
    if canonical_json(obj) != raw:
        raise ValueError("bytes are not canonical JSON")
    return obj


class Verifier:
    """Verifies records against one policy and one trust anchor."""

    def __init__(self, policy: Policy, trust: TrustStore) -> None:
        self.policy = policy
        self.trust = trust
        self._monitor = Monitor(policy)

    # ----------------------------------------------------------------------- one record
    def check_row(
        self,
        row: StoredRecord,
        prev: StoredRecord | None,
        expected_seq: int,
        attachments: Attachments | None = None,
    ) -> list[Finding]:
        """Verify one stored row given its predecessor row (``None`` means genesis)."""
        try:
            return self._check_row(row, prev, expected_seq, attachments)
        except Exception as exc:  # fail closed: anything unexpected is a finding, never a pass
            return [Finding(row.seq, "internal_error", f"{type(exc).__name__}: {exc}")]

    def _check_row(
        self,
        row: StoredRecord,
        prev: StoredRecord | None,
        expected_seq: int,
        attachments: Attachments | None,
    ) -> list[Finding]:
        out: list[Finding] = []
        seq = row.seq

        def add(code: str, detail: str) -> None:
            out.append(Finding(seq, code, detail))

        # 1. canonical, well-formed record
        try:
            obj = _parse_canonical(row.record_bytes)
            record = Record.model_validate(obj)
        except (ValueError, ValidationError) as exc:
            return [Finding(seq, "malformed", f"record bytes rejected: {exc}")]
        # 2. hash column
        record_hash = sha256_hex(row.record_bytes)
        if row.record_hash != record_hash:
            add("hash_column", "stored record_hash differs from the recomputed hash")
        # 3. position and chain linkage
        if record.seq != expected_seq or row.seq != expected_seq:
            add("seq", f"expected seq {expected_seq}, record says {record.seq}, row {row.seq}")
        if prev is None:
            if expected_seq != 0:
                add("chain", "predecessor record is missing")
            elif record.prev_record_hash != GENESIS_HASH:
                add("chain", "first record must link to the genesis hash")
        elif record.prev_record_hash != sha256_hex(prev.record_bytes):
            add("chain", "prev_record_hash does not match the predecessor's bytes")
        # 4. policy
        if record.policy_hash != self.policy.policy_hash:
            add("policy", "record was decided under a different policy")
        # 5. enforcer certificate and signature
        try:
            cert = self.trust.lookup(record.enforcer_cert_id, (ROLE_ENFORCER,), record.timestamp)
            if not signature_is_valid(record, cert_public_key(cert)):
                add("signature", "Ed25519 signature does not verify")
        except PkiError as exc:
            add("enforcer_cert", str(exc))
        # 7. event body (parsed before 6 because the event kind decides the principal's role)
        event: Event | None = None
        try:
            event = Event.from_dict(_parse_canonical(row.event_bytes))
            if canonical_json(event.canonical()) != row.event_bytes:
                raise ValueError("event bytes are not in canonical event form")
            if sha256_hex(row.event_bytes) != record.event_digest:
                add("event", "event body does not match event_digest")
        except (ValueError, TypeError) as exc:
            add("event", f"event body rejected: {exc}")
        # 6. originating principal
        role = ROLE_APPROVER if event is not None and event.kind == KIND_APPROVAL else ROLE_AGENT
        try:
            principal = self.trust.lookup(record.agent_cert_id, (role,), record.timestamp)
        except PkiError as exc:
            add("agent_cert", str(exc))
        else:
            if role == ROLE_APPROVER and event is not None:
                problem = _approval_problem(record, event, cert_public_key(principal), attachments)
                if problem:
                    add("approval", problem)
        # 8. state commitment and link
        state = None
        try:
            state = self._monitor.state_from_canonical(record.serialized_prev_state)
            if state.digest() != record.prev_state_digest:
                add("state", "serialized_prev_state does not hash to prev_state_digest")
        except ValueError as exc:
            add("state", f"serialized_prev_state rejected: {exc}")
        if prev is None:
            if state is not None and state.digest() != self._monitor.initial_state().digest():
                add("genesis_state", "first record must start from the initial state")
        else:
            prev_obj = _loose_json(prev.record_bytes)
            if (
                prev_obj is not None
                and prev_obj.get("next_state_digest") != record.prev_state_digest
            ):
                add(
                    "state_link",
                    "prev_state_digest differs from the predecessor's next_state_digest",
                )
            prev_ts = None if prev_obj is None else prev_obj.get("timestamp")
            if isinstance(prev_ts, int) and record.timestamp < prev_ts:
                add("time", "timestamp is earlier than the predecessor's")
        # 9. replay the decision
        if state is not None and event is not None:
            result = self._monitor.step(state, event)
            if result.decision.verdict.value != record.verdict:
                add(
                    "replay",
                    f"policy gives {result.decision.verdict.value}, record says {record.verdict}",
                )
            if result.state.digest() != record.next_state_digest:
                add("replay", "recomputed next state differs from next_state_digest")
        return out

    # ---------------------------------------------------------------------- whole store
    def verify_record(self, store: RecordStore, seq: int) -> Report:
        """O(1): check the record at ``seq`` using only it and its immediate predecessor."""
        row = store.get(seq)
        if row is None:
            return Report([Finding(seq, "missing", "no record with this seq")], 0)
        prev = store.get(seq - 1) if seq > 0 else None
        return Report(self.check_row(row, prev, seq, store.get_attachment), 1)

    def verify_all(self, store: RecordStore) -> Report:
        """Check every row in order, including that no seq is skipped."""
        report = Report()
        prev: StoredRecord | None = None
        expected = 0
        seen = _Seen()
        for row in store.iter_rows():
            if row.seq != expected:
                report.findings.append(
                    Finding(row.seq, "seq_gap", f"expected seq {expected}, found {row.seq}")
                )
                expected = row.seq  # resynchronise so later rows are still checked
            report.findings.extend(self.check_row(row, prev, expected, store.get_attachment))
            report.findings.extend(_approval_history(row, seen))
            report.records_checked += 1
            prev = row
            expected += 1
        return report


def _approval_problem(
    record: Record,
    event: Event,
    key: Ed25519PublicKey,
    attachments: Attachments | None,
) -> str | None:
    """Why this approval record is not backed by the approver's own signature, if it is not."""
    digest = event.get("approval")
    if attachments is None or not isinstance(digest, str):
        return "approval record has no signed approval"
    body = attachments(digest)
    if body is None or sha256_hex(body) != digest:
        return "signed approval is missing or altered"
    try:
        approval = Approval.model_validate(_parse_canonical(body))
    except (ValueError, ValidationError):
        return "signed approval is malformed"
    if approval.approver_cert_id != record.agent_cert_id:
        return "approval was signed for a different approver"
    if not approval_signature_is_valid(approval, key):
        return "approver's signature does not verify"
    if approval_event(approval).digest() != event.digest():
        return "recorded event differs from what the approver signed"
    early = record.timestamp < approval.issued_at - APPROVAL_SKEW_MS
    if early or record.timestamp > approval.expires_at + APPROVAL_SKEW_MS:
        return "approval was not valid when it was recorded"
    return None


@dataclass
class _Seen:
    """What the whole-chain pass remembers to check approvals against earlier records."""

    escalated: dict[str, str] = field(default_factory=dict)  # record_hash -> event_digest
    approvals: set[str] = field(default_factory=set)


def _approval_history(row: StoredRecord, seen: _Seen) -> list[Finding]:
    """A call approval must answer an earlier ESCALATE of that call, and be used only once."""
    record = _loose_json(row.record_bytes)
    event = _loose_json(row.event_bytes)
    if record is None or event is None:
        return []  # already reported as malformed
    out: list[Finding] = []
    args = event.get("args")
    if event.get("kind") == KIND_APPROVAL and isinstance(args, dict):
        digest = str(args.get("approval"))
        if digest in seen.approvals:
            out.append(Finding(row.seq, "approval_reuse", "the same approval was recorded twice"))
        seen.approvals.add(digest)
        if "request" in args and seen.escalated.get(str(args["request"])) != args.get("call"):
            out.append(
                Finding(row.seq, "approval_request", "no earlier ESCALATE record for this call")
            )
    elif record.get("verdict") == "ESCALATE":
        seen.escalated[sha256_hex(row.record_bytes)] = str(record.get("event_digest"))
    return out


def _loose_json(raw: bytes) -> dict[str, Any] | None:
    """Best-effort parse of a neighbour's bytes; its own check reports any malformation."""
    try:
        obj = json.loads(raw)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None
