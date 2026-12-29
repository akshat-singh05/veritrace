"""Approve requests, and feed signed approvals into the monitor.

Role in the invention (element 4): ``approve`` runs on the human's side with the approver's
key. ``apply_approvals`` runs in the gateway: it checks each signed approval again and records
it as a monitor event, so the state advances through a signed record before the approved call
is re-evaluated. An approval is marked applied *before* it is recorded, so a crash loses the
approval (fail closed) instead of ever granting it twice.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from collections.abc import Callable

from veritrace.escalation.queue import APPLIED, APPROVED, PENDING, REJECTED, ApprovalQueue
from veritrace.pki.identity import ROLE_APPROVER, Identity, PkiError, cert_public_key
from veritrace.pki.trust import TrustStore
from veritrace.record.approval import (
    Approval,
    approval_event,
    approval_signature_is_valid,
    sign_approval,
)
from veritrace.record.recorder import Recorded, Recorder

log = logging.getLogger("veritrace.escalation")

DEFAULT_TTL_MS = 5 * 60_000
INVALID = "invalid"


class ApprovalError(RuntimeError):
    """The request cannot be approved or rejected."""


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def approve(
    queue: ApprovalQueue,
    request_id: str,
    approver: Identity,
    *,
    ttl_ms: int = DEFAULT_TTL_MS,
    clock: Callable[[], int] = _now_ms,
) -> Approval:
    """Sign an approval for one pending request."""
    if approver.role != ROLE_APPROVER:
        raise ApprovalError("only an approver identity can approve")
    request = queue.get(request_id)
    if request is None or request.status != PENDING:
        raise ApprovalError(f"no pending request {request_id!r}")
    now = clock()
    approval = sign_approval(
        {
            "action": request.tool,
            "args": request.args,
            "request": request.record_hash,
            "call": request.call,
            "approver_cert_id": approver.cert_id,
            "issued_at": now,
            "expires_at": now + ttl_ms,
            "nonce": secrets.token_hex(16),
        },
        approver,
    )
    if not queue.move(request_id, PENDING, APPROVED, approval.canonical_bytes()):
        raise ApprovalError("the request changed while approving")
    return approval


def reject(queue: ApprovalQueue, request_id: str) -> None:
    if not queue.move(request_id, PENDING, REJECTED):
        raise ApprovalError(f"no pending request {request_id!r}")


def apply_approvals(
    queue: ApprovalQueue,
    recorder: Recorder,
    trust: TrustStore,
    *,
    clock: Callable[[], int] = _now_ms,
) -> list[Recorded]:
    """Record every valid approved request as a monitor event."""
    applied: list[Recorded] = []
    for request in queue.with_status(APPROVED):
        try:
            approval = Approval.model_validate(json.loads(request.approval or b""))
            now = clock()
            cert = trust.lookup(approval.approver_cert_id, (ROLE_APPROVER,), now)
            ok = (
                approval_signature_is_valid(approval, cert_public_key(cert))
                and approval.request == request.record_hash
                and approval.call == request.call
                and approval.action == request.tool
                and now <= approval.expires_at
            )
        except (ValueError, PkiError) as exc:
            log.warning("rejecting approval for %s: %s", request.id, exc)
            ok = False
        if not ok:
            queue.move(request.id, APPROVED, INVALID)
            continue
        if queue.move(request.id, APPROVED, APPLIED):
            applied.append(
                recorder.record(
                    approval_event(approval),
                    approval.approver_cert_id,
                    attachment=approval.canonical_bytes(),
                )
            )
    return applied
