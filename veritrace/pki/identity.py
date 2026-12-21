"""Identities and certificate helpers.

Role in the invention (elements 2, 3 and 5): every signature in VeriTrace is made by an
*identity*: a role (enforcer, agent, tool adapter, approver), an Ed25519 key and an X.509
certificate issued by the local CA. A record names its signer by ``cert_id`` (the SHA-256 of
the certificate's DER bytes), so a verifier can look up exactly which certificate vouched for
the signature and check that its role is the one that role may sign for.

The role is carried in the certificate subject's Organizational Unit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

ROLE_CA = "ca"
ROLE_ENFORCER = "enforcer"
ROLE_AGENT = "agent"
ROLE_TOOL = "tool"
ROLE_APPROVER = "approver"
ROLES = (ROLE_CA, ROLE_ENFORCER, ROLE_AGENT, ROLE_TOOL, ROLE_APPROVER)
ISSUED_ROLES = (ROLE_ENFORCER, ROLE_AGENT, ROLE_TOOL, ROLE_APPROVER)


class PkiError(ValueError):
    """A certificate, key or identity is invalid. Callers must fail closed."""


def cert_id(cert: x509.Certificate) -> str:
    """Stable identifier of a certificate: lower-case hex SHA-256 of its DER encoding."""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _subject_value(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> str:
    attrs = cert.subject.get_attributes_for_oid(oid)
    if len(attrs) != 1 or not isinstance(attrs[0].value, str):
        raise PkiError("certificate subject is missing a required field")
    return attrs[0].value


def cert_role(cert: x509.Certificate) -> str:
    """The role stored in the certificate subject (Organizational Unit)."""
    role = _subject_value(cert, NameOID.ORGANIZATIONAL_UNIT_NAME)
    if role not in ROLES:
        raise PkiError(f"unknown role {role!r}")
    return role


def cert_name(cert: x509.Certificate) -> str:
    """The identity's name (Common Name)."""
    return _subject_value(cert, NameOID.COMMON_NAME)


def cert_public_key(cert: x509.Certificate) -> Ed25519PublicKey:
    """The certificate's public key, which must be Ed25519."""
    key = cert.public_key()
    if not isinstance(key, Ed25519PublicKey):
        raise PkiError("only Ed25519 keys are supported")
    return key


@dataclass(frozen=True)
class Identity:
    """A certificate plus (optionally) its private key. Verifiers hold identities without keys."""

    certificate: x509.Certificate
    private_key: Ed25519PrivateKey | None = None

    @property
    def cert_id(self) -> str:
        return cert_id(self.certificate)

    @property
    def role(self) -> str:
        return cert_role(self.certificate)

    @property
    def name(self) -> str:
        return cert_name(self.certificate)

    @property
    def public_key(self) -> Ed25519PublicKey:
        return cert_public_key(self.certificate)

    def sign(self, data: bytes) -> bytes:
        """Ed25519 signature over ``data``. Raises if this identity has no private key."""
        if self.private_key is None:
            raise PkiError("this identity has no private key")
        return self.private_key.sign(data)

    def check_key_matches_certificate(self) -> None:
        """Raise unless the private key is the one the certificate certifies."""
        if self.private_key is None:
            return
        mine = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        theirs = self.public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if mine != theirs:
            raise PkiError("private key does not match the certificate")
