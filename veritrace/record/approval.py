"""Signed human approvals: the format, and the monitor event each one becomes.

Role in the invention (element 4): an approval is not a flag in a database. It is a document
signed with an approver's key, stored beside the chain, and turned into a monitor input event
by the fixed function ``approval_event``. The record of that event commits to the digest of
the signed document, so the auditor can check that the enforcer did not invent the approval.

Two forms:

* **call approval** (``request`` and ``call`` set): answers one ESCALATE record. It grants
  exactly that call (tool and arguments) exactly once.
* **standing approval** (both ``None``): only the named facts, for policies that test
  ``ONCE(approval(...))``. It grants nothing by itself.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict

from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import Identity
from veritrace.policy import Event
from veritrace.record.capability import Millis, Nonce
from veritrace.record.schema import Hex64, Hex128
from veritrace.record.signing import message_is_valid, sign_message

APPROVAL_DOMAIN = b"veritrace/approval/v1\n"


class Approval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    action: str
    args: dict[str, str | int]
    request: Hex64 | None  # record_hash of the ESCALATE record being answered
    call: Hex64 | None  # event_digest of the call being approved
    approver_cert_id: Hex64
    issued_at: Millis
    expires_at: Millis
    nonce: Nonce
    signature: Hex128

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    def digest(self) -> str:
        return sha256_hex(self.canonical_bytes())


def sign_approval(fields: dict[str, Any], approver: Identity) -> Approval:
    signature = sign_message(APPROVAL_DOMAIN, fields, approver)
    return Approval.model_validate({**fields, "signature": signature})


def approval_signature_is_valid(approval: Approval, key: Ed25519PublicKey) -> bool:
    return message_is_valid(APPROVAL_DOMAIN, approval.to_dict(), key)


def approval_event(approval: Approval) -> Event:
    """The one way an approval enters the monitor. Reserved names override the call's."""
    args: dict[str, str | int] = {
        **approval.args,
        "action": approval.action,
        "approval": approval.digest(),
    }
    args.pop("call", None)
    args.pop("request", None)
    if approval.call is not None:
        args["call"] = approval.call
    if approval.request is not None:
        args["request"] = approval.request
    return Event.approval(args)
