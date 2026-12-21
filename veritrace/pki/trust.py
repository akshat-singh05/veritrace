"""Trust store: which certificates a verifier accepts, and for which role and time.

Role in the invention (element 5): the independent auditor trusts one thing, the CA
certificate. From it, a record's ``enforcer_cert_id`` or ``agent_cert_id`` is accepted only if
that certificate (a) was issued by the CA, (b) carries the expected role, and (c) was valid at
the record's timestamp. Timestamps are the enforcer's own claim (see the threat model).

Out of scope for the prototype: revocation lists and intermediate CAs.
"""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from veritrace.pki.identity import ROLE_CA, PkiError, cert_id, cert_role
from veritrace.pki.keys import load_certificate


class TrustError(PkiError):
    """A certificate is unknown, untrusted, of the wrong role, or not valid at that time."""


class TrustStore:
    """A set of certificates accepted because the CA issued them."""

    def __init__(self, ca_certificate: x509.Certificate) -> None:
        if cert_role(ca_certificate) != ROLE_CA:
            raise TrustError("trust anchor must have role 'ca'")
        try:
            ca_certificate.verify_directly_issued_by(ca_certificate)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise TrustError("trust anchor is not a valid self-signed certificate") from exc
        constraints = ca_certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        if not constraints.value.ca:
            raise TrustError("trust anchor is not marked as a CA")
        self.ca_certificate = ca_certificate
        self.ca_cert_id = cert_id(ca_certificate)
        self._certs: dict[str, x509.Certificate] = {}

    def add(self, cert: x509.Certificate) -> str:
        """Accept ``cert`` if the CA issued it; return its id. Raises ``TrustError`` otherwise."""
        try:
            cert.verify_directly_issued_by(self.ca_certificate)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise TrustError("certificate was not issued by the trusted CA") from exc
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        if constraints.value.ca:
            raise TrustError("end-entity certificate must not be a CA")
        cid = cert_id(cert)
        self._certs[cid] = cert
        return cid

    def lookup(self, cid: str, roles: Collection[str], at_ms: int) -> x509.Certificate:
        """Return the certificate with this id if it has an allowed role and is valid then."""
        cert = self._certs.get(cid)
        if cert is None:
            raise TrustError("unknown certificate id")
        role = cert_role(cert)
        if role not in roles:
            raise TrustError(f"certificate has role {role!r}, expected one of {sorted(roles)}")
        not_before = int(cert.not_valid_before_utc.timestamp() * 1000)
        not_after = int(cert.not_valid_after_utc.timestamp() * 1000)
        if not not_before <= at_ms <= not_after:
            raise TrustError("certificate was not valid at the record's timestamp")
        return cert

    @classmethod
    def from_keys_dir(cls, keys_dir: Path) -> TrustStore:
        """Build a store from the CA certificate and every identity certificate in ``keys_dir``.

        Only ``*.cert.pem`` files are read, never private keys.
        """
        ca_files = sorted((keys_dir / "ca").glob("*.cert.pem"))
        if len(ca_files) != 1:
            raise TrustError(f"expected exactly one CA certificate in {keys_dir / 'ca'}")
        store = cls(load_certificate(ca_files[0]))
        for path in sorted((keys_dir / "identities").glob("*.cert.pem")):
            store.add(load_certificate(path))
        return store
