"""Local certificate authority for the prototype.

Role in the invention (elements 2, 3 and 5): issues the X.509 certificates that tie each
signing key to a role. It is a *prototype CA*: one self-signed Ed25519 root, no intermediate
CAs, no revocation. A deployment would use a real PKI or KMS.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from veritrace.pki.identity import ISSUED_ROLES, ROLE_CA, Identity, PkiError

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
ORG = "VeriTrace"


def check_name(name: str) -> str:
    """Names become file names, so only a safe character set is allowed."""
    if not _NAME_RE.match(name):
        raise PkiError(f"invalid identity name {name!r}: use letters, digits, '_', '.', '-'")
    return name


def _subject(role: str, name: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, role),
            x509.NameAttribute(NameOID.COMMON_NAME, name),
        ]
    )


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


class LocalCA:
    """A self-signed Ed25519 root that can issue role certificates."""

    def __init__(self, identity: Identity) -> None:
        if identity.role != ROLE_CA or identity.private_key is None:
            raise PkiError("a CA needs a certificate with role 'ca' and its private key")
        identity.check_key_matches_certificate()
        self.identity = identity

    @property
    def certificate(self) -> x509.Certificate:
        return self.identity.certificate

    @classmethod
    def create(
        cls,
        name: str = "veritrace-local-ca",
        *,
        now: datetime | None = None,
        valid_days: int = 3650,
    ) -> LocalCA:
        """Generate a new root key and self-signed certificate."""
        check_name(name)
        start = (now or datetime.now(UTC)) - timedelta(minutes=5)
        key = Ed25519PrivateKey.generate()
        subject = _subject(ROLE_CA, name)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=valid_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_key_usage(ca=True), critical=True)
            .sign(key, None)
        )
        return cls(Identity(cert, key))

    def issue(
        self,
        role: str,
        name: str,
        *,
        now: datetime | None = None,
        valid_days: int = 365,
    ) -> Identity:
        """Generate a fresh key and a certificate for ``role`` / ``name``."""
        if role not in ISSUED_ROLES:
            raise PkiError(f"cannot issue role {role!r}; choose one of {ISSUED_ROLES}")
        check_name(name)
        assert self.identity.private_key is not None
        start = (now or datetime.now(UTC)) - timedelta(minutes=5)
        key = Ed25519PrivateKey.generate()
        cert = (
            x509.CertificateBuilder()
            .subject_name(_subject(role, name))
            .issuer_name(self.certificate.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + timedelta(days=valid_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(ca=False), critical=True)
            .sign(self.identity.private_key, None)
        )
        return Identity(cert, key)
