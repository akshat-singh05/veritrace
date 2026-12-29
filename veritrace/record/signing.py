"""Signing and signature checking for records.

Role in the invention (element 2): the enforcer signs ``DOMAIN || JCS(unsigned record)`` with
Ed25519. The domain prefix means a signature made for a record can never be valid for any
other kind of VeriTrace message (token, receipt, approval), and it versions the format
without adding a field to the record.

These two functions are the shared "crypto primitives" that both the recorder and the
independent auditor use.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from veritrace.canon import canonical_json
from veritrace.pki.identity import Identity, PkiError
from veritrace.record.schema import UNSIGNED_FIELDS, Record

SIGN_DOMAIN = b"veritrace/record/v1\n"


def signing_input(unsigned: Mapping[str, Any]) -> bytes:
    """The exact bytes that are signed."""
    if set(unsigned) != set(UNSIGNED_FIELDS):
        raise ValueError("unsigned record has the wrong set of fields")
    return SIGN_DOMAIN + canonical_json(dict(unsigned))


def sign_record(unsigned: Mapping[str, Any], signer: Identity) -> Record:
    """Sign the fields with the enforcer's key and return the complete record."""
    if signer.private_key is None:
        raise PkiError("signer has no private key")
    signature = signer.sign(signing_input(unsigned)).hex()
    return Record.model_validate({**unsigned, "signature": signature})


def signature_is_valid(record: Record, public_key: Ed25519PublicKey) -> bool:
    """Does ``record.signature`` verify under ``public_key``? Never raises on a bad signature."""
    try:
        public_key.verify(bytes.fromhex(record.signature), signing_input(record.unsigned_dict()))
    except (InvalidSignature, ValueError):
        return False
    return True


def sign_message(domain: bytes, unsigned: Mapping[str, Any], signer: Identity) -> str:
    """Ed25519 signature (hex) over ``domain || JCS(unsigned)``; used by tokens and receipts."""
    return signer.sign(domain + canonical_json(dict(unsigned))).hex()


def message_is_valid(
    domain: bytes, signed: Mapping[str, Any], public_key: Ed25519PublicKey
) -> bool:
    """Check a ``sign_message`` signature carried in ``signed["signature"]``."""
    body = {k: v for k, v in signed.items() if k != "signature"}
    try:
        public_key.verify(bytes.fromhex(str(signed["signature"])), domain + canonical_json(body))
    except (InvalidSignature, ValueError, KeyError):
        return False
    return True
