"""The state-committed audit record (invention element 2).

One record per decision. It commits, under one enforcer signature, to:

* the position in the chain            ``seq``, ``prev_record_hash``
* the rules in force                   ``policy_hash``
* the monitor's state BEFORE           ``prev_state_digest`` and ``serialized_prev_state``
* the input                            ``event_digest``
* the outcome                          ``verdict`` and ``next_state_digest``
* who and when                         ``enforcer_cert_id``, ``agent_cert_id``, ``timestamp``

Because the previous state is stored *inside* the record, an auditor can re-run the single
decision (policy + stored state + event -> verdict + next state) without replaying history.

Field notes:
* ``agent_cert_id`` is the certificate of the principal that originated the event: an agent for
  a tool call, an approver for an approval event.
* ``timestamp`` is integer milliseconds since the Unix epoch, as claimed by the enforcer.
* Digests and certificate ids are lower-case hex SHA-256; the signature is lower-case hex Ed25519.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from veritrace.canon import canonical_json, sha256_hex
from veritrace.policy.events import MAX_INT

GENESIS_HASH = "0" * 64  # prev_record_hash of the first record

Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Hex128 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]

#: Fields covered by the signature (everything except the signature itself).
UNSIGNED_FIELDS = (
    "seq",
    "prev_record_hash",
    "policy_hash",
    "prev_state_digest",
    "serialized_prev_state",
    "event_digest",
    "verdict",
    "next_state_digest",
    "timestamp",
    "enforcer_cert_id",
    "agent_cert_id",
)


class Record(BaseModel):
    """A signed audit record. Frozen and strict: unknown fields and wrong types are errors."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    seq: Annotated[int, Field(ge=0, le=MAX_INT)]
    prev_record_hash: Hex64
    policy_hash: Hex64
    prev_state_digest: Hex64
    serialized_prev_state: dict[str, Any]
    event_digest: Hex64
    verdict: Literal["ALLOW", "DENY", "ESCALATE"]
    next_state_digest: Hex64
    timestamp: Annotated[int, Field(ge=0, le=MAX_INT)]
    enforcer_cert_id: Hex64
    agent_cert_id: Hex64
    signature: Hex128

    def to_dict(self) -> dict[str, Any]:
        """JSON-compatible dict of every field, including the signature."""
        return self.model_dump(mode="json")

    def unsigned_dict(self) -> dict[str, Any]:
        """The fields the signature covers."""
        full = self.to_dict()
        return {name: full[name] for name in UNSIGNED_FIELDS}

    def canonical_bytes(self) -> bytes:
        """RFC 8785 canonical bytes of the whole record: what is stored and hashed."""
        return canonical_json(self.to_dict())

    def record_hash(self) -> str:
        """SHA-256 of the canonical bytes (signature included).

        This is the ``prev_record_hash`` of the next record and the ``record_hash`` that an
        execution token binds to (Phase 4).
        """
        return sha256_hex(self.canonical_bytes())
