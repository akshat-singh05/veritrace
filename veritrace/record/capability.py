"""Execution tokens and execution receipts: schemas, signing and checking.

Role in the invention (element 3): the token is a signed, single-use permission bound to one
audit record; the receipt is the tool side's signed statement of what it then did, pointing
back to that record. These schemas are shared by the gateway (issues tokens), the tool
adapter (checks tokens, signs receipts) and the independent auditor (checks receipts), so
they live with the record format and depend on nothing enforcement-specific.

Each message type has its own signing domain, so a signature over one can never be accepted
as a signature over another.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from veritrace.pki.identity import Identity
from veritrace.record.schema import Hex64, Hex128
from veritrace.record.signing import message_is_valid, sign_message

TOKEN_DOMAIN = b"veritrace/token/v1\n"
RECEIPT_DOMAIN = b"veritrace/receipt/v1\n"

Nonce = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
SeqNo = Annotated[int, Field(ge=0, le=2**53 - 1)]
Millis = Annotated[int, Field(ge=0, le=2**53 - 1)]


class _Signed(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    signature: Hex128

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class Token(_Signed):
    """Permission to run ``tool`` once with exactly these arguments, for one record."""

    seq: SeqNo
    record_hash: Hex64
    next_state_digest: Hex64
    tool: str
    args_digest: Hex64
    nonce: Nonce
    audience: Hex64  # certificate id of the one tool adapter that may honour it
    issued_at: Millis
    expires_at: Millis
    enforcer_cert_id: Hex64


class Receipt(_Signed):
    """The tool adapter's signed statement that it executed the action of one record."""

    seq: SeqNo
    record_hash: Hex64
    tool: str
    args_digest: Hex64
    event_digest: Hex64  # recomputed by the adapter from the arguments it actually received
    nonce: Nonce
    status: Literal["ok", "error"]
    result_digest: Hex64
    timestamp: Millis
    adapter_cert_id: Hex64


def sign_token(fields: dict[str, Any], enforcer: Identity) -> Token:
    return Token.model_validate(
        {**fields, "signature": sign_message(TOKEN_DOMAIN, fields, enforcer)}
    )


def sign_receipt(fields: dict[str, Any], adapter: Identity) -> Receipt:
    return Receipt.model_validate(
        {**fields, "signature": sign_message(RECEIPT_DOMAIN, fields, adapter)}
    )


def token_signature_is_valid(token: Token, key: Ed25519PublicKey) -> bool:
    return message_is_valid(TOKEN_DOMAIN, token.to_dict(), key)


def receipt_signature_is_valid(receipt: Receipt, key: Ed25519PublicKey) -> bool:
    return message_is_valid(RECEIPT_DOMAIN, receipt.to_dict(), key)
