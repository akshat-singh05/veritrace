"""Local CA, identities, key files and the trust store."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from veritrace.pki import (
    Identity,
    LocalCA,
    PkiError,
    TrustError,
    TrustStore,
    cert_id,
    load_ca,
    load_identity,
    save_identity,
)
from veritrace.pki.__main__ import init_demo, main
from veritrace.pki.identity import cert_name, cert_public_key, cert_role
from veritrace.pki.keys import (
    identity_paths,
    load_certificate,
    load_private_key,
    save_private_key,
)

ROOT = Path(__file__).resolve().parent.parent


def ms(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def test_ca_issues_each_role_with_name_and_ed25519_key() -> None:
    ca = LocalCA.create()
    for role in ("enforcer", "agent", "tool", "approver"):
        identity = ca.issue(role, f"{role}-x")
        assert identity.role == role and identity.name == f"{role}-x"
        assert cert_role(identity.certificate) == role
        assert cert_name(identity.certificate) == f"{role}-x"
        assert len(identity.cert_id) == 64 and identity.cert_id == cert_id(identity.certificate)
        assert cert_public_key(identity.certificate) is not None
        sig = identity.sign(b"hello")
        identity.public_key.verify(sig, b"hello")


def test_cert_ids_are_unique_per_issue() -> None:
    ca = LocalCA.create()
    assert ca.issue("agent", "a").cert_id != ca.issue("agent", "a").cert_id


@pytest.mark.parametrize("name", ["", "../evil", "a/b", "a b", "x" * 65, ".hidden", "a\\b"])
def test_unsafe_names_rejected(name: str) -> None:
    with pytest.raises(PkiError):
        LocalCA.create().issue("agent", name)


def test_cannot_issue_ca_or_unknown_roles() -> None:
    ca = LocalCA.create()
    for role in ("ca", "root", ""):
        with pytest.raises(PkiError):
            ca.issue(role, "x")


def test_ca_requires_a_ca_identity_with_key() -> None:
    ca = LocalCA.create()
    leaf = ca.issue("agent", "a")
    with pytest.raises(PkiError):
        LocalCA(leaf)
    with pytest.raises(PkiError):
        LocalCA(Identity(ca.certificate, None))
    with pytest.raises(PkiError):
        Identity(ca.certificate).sign(b"x")


def test_trust_store_accepts_only_certificates_issued_by_its_ca() -> None:
    ca, other = LocalCA.create(), LocalCA.create()
    store = TrustStore(ca.certificate)
    mine = ca.issue("agent", "a")
    theirs = other.issue("agent", "a")
    assert store.add(mine.certificate) == mine.cert_id
    with pytest.raises(TrustError):
        store.add(theirs.certificate)
    with pytest.raises(TrustError):  # a CA certificate is not an end entity
        store.add(ca.certificate)


def test_trust_anchor_must_be_a_self_signed_ca() -> None:
    ca = LocalCA.create()
    with pytest.raises(TrustError):
        TrustStore(ca.issue("agent", "a").certificate)  # wrong role
    assert TrustStore(ca.certificate).ca_cert_id == ca.identity.cert_id


def test_lookup_checks_known_role_and_validity_window() -> None:
    ca = LocalCA.create()
    store = TrustStore(ca.certificate)
    now = datetime.now(UTC)
    agent = ca.issue("agent", "a", now=now, valid_days=1)
    store.add(agent.certificate)
    inside = ms(now + timedelta(hours=1))
    assert store.lookup(agent.cert_id, ("agent",), inside) is not None
    with pytest.raises(TrustError, match="unknown"):
        store.lookup("0" * 64, ("agent",), inside)
    with pytest.raises(TrustError, match="role"):
        store.lookup(agent.cert_id, ("enforcer",), inside)
    with pytest.raises(TrustError, match="not valid"):
        store.lookup(agent.cert_id, ("agent",), ms(now + timedelta(days=2)))  # expired
    with pytest.raises(TrustError, match="not valid"):
        store.lookup(agent.cert_id, ("agent",), ms(now - timedelta(days=1)))  # not yet valid


def test_key_and_certificate_roundtrip_through_files(tmp_path: Path) -> None:
    ca = LocalCA.create()
    enforcer = ca.issue("enforcer", "enf")
    save_identity(tmp_path, ca.identity)
    save_identity(tmp_path, enforcer)
    key_path, cert_path = identity_paths(tmp_path, enforcer)
    assert key_path.parent.name == "identities" and key_path.name == "enforcer-enf.key.pem"
    loaded = load_identity(key_path, cert_path)
    assert loaded.cert_id == enforcer.cert_id
    loaded.public_key.verify(loaded.sign(b"x"), b"x")
    assert load_ca(tmp_path, ca.identity.name).identity.cert_id == ca.identity.cert_id
    assert load_certificate(cert_path).serial_number == enforcer.certificate.serial_number


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_private_key_files_are_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "k.pem"
    save_private_key(Ed25519PrivateKey.generate(), path)
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_passphrase_protected_key(tmp_path: Path) -> None:
    key, path = Ed25519PrivateKey.generate(), tmp_path / "k.pem"
    save_private_key(key, path, b"correct horse")
    assert b"ENCRYPTED" in path.read_bytes()
    assert load_private_key(path, b"correct horse").private_bytes_raw() == key.private_bytes_raw()
    with pytest.raises(PkiError):
        load_private_key(path, b"wrong")
    with pytest.raises(PkiError):
        load_private_key(path)  # password missing


def test_loading_rejects_garbage_and_non_ed25519_keys(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_text("not a pem", encoding="utf-8")
    with pytest.raises(PkiError):
        load_private_key(bad)
    with pytest.raises(PkiError):
        load_certificate(bad)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    pem = ec_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (tmp_path / "ec.pem").write_bytes(pem)
    with pytest.raises(PkiError, match="Ed25519"):
        load_private_key(tmp_path / "ec.pem")


def test_key_that_does_not_match_certificate_is_rejected(tmp_path: Path) -> None:
    ca = LocalCA.create()
    one, two = ca.issue("agent", "one"), ca.issue("agent", "two")
    save_identity(tmp_path, one)
    key_two, _ = identity_paths(tmp_path, two)
    save_private_key(two.private_key, key_two)  # type: ignore[arg-type]
    _, cert_one = identity_paths(tmp_path, one)
    with pytest.raises(PkiError, match="match"):
        load_identity(key_two, cert_one)


def test_trust_store_from_keys_dir_reads_only_certificates(tmp_path: Path) -> None:
    ids = init_demo(tmp_path)
    store = TrustStore.from_keys_dir(tmp_path)
    enforcer_id = next(v for k, v in ids.items() if k.startswith("enforcer-"))
    assert store.lookup(enforcer_id, ("enforcer",), int(datetime.now(UTC).timestamp() * 1000))
    with pytest.raises(TrustError):
        TrustStore.from_keys_dir(tmp_path / "missing")


def test_init_demo_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "keys"
    assert main(["init-demo", "--dir", str(target)]) == 0
    assert "DEMO ONLY" in capsys.readouterr().out
    assert main(["init-demo", "--dir", str(target)]) == 2  # refuses to overwrite
    assert "already exists" in capsys.readouterr().err
    assert main(["init-demo", "--dir", str(target), "--force"]) == 0
    assert len(list((target / "identities").glob("*.key.pem"))) == 5


def test_keys_are_gitignored() -> None:
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "keys/" in lines and "*.pem" in lines
