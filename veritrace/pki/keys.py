"""Loading and saving keys and certificates (PEM files).

Role in the invention: keys are never hardcoded. They live in files under ``./keys`` (git
ignored), and are loaded at startup. The demo generator writes *unencrypted* demo keys; a
passphrase can be supplied for real use.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from veritrace.pki.ca import LocalCA
from veritrace.pki.identity import Identity, PkiError


def save_private_key(key: Ed25519PrivateKey, path: Path, password: bytes | None = None) -> None:
    """Write a PKCS#8 PEM, readable only by the owner where the OS supports it."""
    enc: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    with contextlib.suppress(OSError):  # Windows ignores POSIX modes
        path.chmod(0o600)


def load_private_key(path: Path, password: bytes | None = None) -> Ed25519PrivateKey:
    """Load an Ed25519 private key; anything else is rejected."""
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password)
    except (ValueError, TypeError) as exc:
        raise PkiError(f"cannot load private key {path.name}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise PkiError(f"{path.name} is not an Ed25519 key")
    return key


def save_certificate(cert: x509.Certificate, path: Path) -> None:
    """Write a certificate as PEM."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_certificate(path: Path) -> x509.Certificate:
    """Load a PEM certificate."""
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except ValueError as exc:
        raise PkiError(f"cannot load certificate {path.name}: {exc}") from exc


def load_identity(key_path: Path, cert_path: Path, password: bytes | None = None) -> Identity:
    """Load a key and certificate and check that they belong together."""
    identity = Identity(load_certificate(cert_path), load_private_key(key_path, password))
    identity.check_key_matches_certificate()
    return identity


def identity_paths(keys_dir: Path, identity: Identity) -> tuple[Path, Path]:
    """Where an identity's key and certificate live under ``keys_dir``."""
    stem = f"{identity.role}-{identity.name}"
    folder = keys_dir / "ca" if identity.role == "ca" else keys_dir / "identities"
    return folder / f"{stem}.key.pem", folder / f"{stem}.cert.pem"


def load_named_identity(
    keys_dir: Path, role: str, name: str, password: bytes | None = None
) -> Identity:
    """Load ``role``/``name`` from the standard layout written by ``save_identity``."""
    folder = keys_dir / "identities"
    stem = f"{role}-{name}"
    identity = load_identity(folder / f"{stem}.key.pem", folder / f"{stem}.cert.pem", password)
    if identity.role != role or identity.name != name:
        raise PkiError(f"{stem}: certificate says {identity.role}/{identity.name}")
    return identity


def save_identity(keys_dir: Path, identity: Identity, password: bytes | None = None) -> None:
    """Persist an identity (key and certificate) in the standard layout."""
    key_path, cert_path = identity_paths(keys_dir, identity)
    if identity.private_key is not None:
        save_private_key(identity.private_key, key_path, password)
    save_certificate(identity.certificate, cert_path)


def load_ca(
    keys_dir: Path, name: str = "veritrace-local-ca", password: bytes | None = None
) -> LocalCA:
    """Load the CA identity saved by ``save_identity``."""
    stem = f"ca-{name}"
    return LocalCA(
        load_identity(
            keys_dir / "ca" / f"{stem}.key.pem", keys_dir / "ca" / f"{stem}.cert.pem", password
        )
    )
