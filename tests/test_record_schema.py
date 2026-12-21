"""Record schema, canonical encoding, hashing and signing."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from veritrace.canon import canonical_json, digest, sha256_hex
from veritrace.pki import LocalCA
from veritrace.record import GENESIS_HASH, SIGN_DOMAIN, Record, sign_record, signature_is_valid
from veritrace.record.schema import UNSIGNED_FIELDS
from veritrace.record.signing import signing_input

H = "ab" * 32


def unsigned(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "seq": 0,
        "prev_record_hash": GENESIS_HASH,
        "policy_hash": H,
        "prev_state_digest": H,
        "serialized_prev_state": {"v": 1, "nodes": []},
        "event_digest": H,
        "verdict": "ALLOW",
        "next_state_digest": H,
        "timestamp": 1_700_000_000_000,
        "enforcer_cert_id": H,
        "agent_cert_id": H,
    }
    base.update(over)
    return base


@pytest.fixture(scope="module")
def signer():  # type: ignore[no-untyped-def]
    return LocalCA.create().issue("enforcer", "e")


# ------------------------------------------------------------------------------ canon
def test_jcs_rfc8785_reference_vector() -> None:
    # Example from RFC 8785 section 3.2.4 (numbers, strings, literals).
    data = {
        "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"/",
        "literals": [None, True, False],
    }
    expected = (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonical_json(data).decode("utf-8") == expected


def test_jcs_sorts_keys_and_has_no_whitespace() -> None:
    assert canonical_json({"b": 1, "a": [2, {"d": 0, "c": 1}]}) == b'{"a":[2,{"c":1,"d":0}],"b":1}'
    assert digest({"a": 1}) == sha256_hex(b'{"a":1}')


# ---------------------------------------------------------------------------- schema
def test_valid_record_and_exact_field_set(signer) -> None:  # type: ignore[no-untyped-def]
    rec = sign_record(unsigned(), signer)
    assert set(rec.to_dict()) == set(UNSIGNED_FIELDS) | {"signature"}
    assert set(rec.unsigned_dict()) == set(UNSIGNED_FIELDS)
    assert len(rec.signature) == 128 and len(rec.record_hash()) == 64


@pytest.mark.parametrize(
    "bad",
    [
        {"seq": -1},
        {"seq": "0"},
        {"seq": 1.0},
        {"seq": True},
        {"seq": 2**53},
        {"verdict": "MAYBE"},
        {"verdict": "allow"},
        {"policy_hash": "AB" * 32},  # upper case
        {"policy_hash": "ab" * 31},  # too short
        {"event_digest": "zz" * 32},
        {"timestamp": -5},
        {"timestamp": "now"},
        {"serialized_prev_state": "not a dict"},
        {"extra_field": 1},
    ],
)
def test_malformed_records_rejected(bad: dict[str, Any], signer) -> None:  # type: ignore[no-untyped-def]
    good = sign_record(unsigned(), signer).to_dict()
    with pytest.raises(ValidationError):
        Record.model_validate({**good, **bad})


def test_missing_field_rejected(signer) -> None:  # type: ignore[no-untyped-def]
    good = sign_record(unsigned(), signer).to_dict()
    for name in good:
        broken = {k: v for k, v in good.items() if k != name}
        with pytest.raises(ValidationError):
            Record.model_validate(broken)


def test_record_hash_is_deterministic_and_covers_signature(signer) -> None:  # type: ignore[no-untyped-def]
    a, b = sign_record(unsigned(), signer), sign_record(unsigned(), signer)
    assert a == b and a.record_hash() == b.record_hash()  # Ed25519 is deterministic
    other = sign_record(unsigned(seq=1), signer)
    assert other.record_hash() != a.record_hash()
    swapped = Record.model_validate({**a.to_dict(), "signature": other.signature})
    assert swapped.record_hash() != a.record_hash()


# --------------------------------------------------------------------------- signing
def test_signature_verifies_and_detects_any_field_change(signer) -> None:  # type: ignore[no-untyped-def]
    rec = sign_record(unsigned(), signer)
    assert signature_is_valid(rec, signer.public_key)
    changes: dict[str, Any] = {
        "seq": 1,
        "prev_record_hash": H,
        "policy_hash": "cd" * 32,
        "prev_state_digest": "cd" * 32,
        "serialized_prev_state": {"v": 1, "nodes": [{"n": 1}]},
        "event_digest": "cd" * 32,
        "verdict": "DENY",
        "next_state_digest": "cd" * 32,
        "timestamp": 1_700_000_000_001,
        "enforcer_cert_id": "cd" * 32,
        "agent_cert_id": "cd" * 32,
    }
    assert set(changes) == set(UNSIGNED_FIELDS)
    for name, value in changes.items():
        forged = Record.model_validate({**rec.to_dict(), name: value})
        assert not signature_is_valid(forged, signer.public_key), name


def test_wrong_key_does_not_verify(signer) -> None:  # type: ignore[no-untyped-def]
    rec = sign_record(unsigned(), signer)
    other = LocalCA.create().issue("enforcer", "e2")
    assert not signature_is_valid(rec, other.public_key)


def test_signature_is_domain_separated(signer) -> None:  # type: ignore[no-untyped-def]
    fields = unsigned()
    rec = sign_record(fields, signer)
    assert signing_input(fields).startswith(SIGN_DOMAIN)
    # The same bytes WITHOUT the domain prefix must not verify: a signature over a record can
    # never be replayed as some other kind of message, and vice versa.
    raw = signer.sign(canonical_json(fields)).hex()
    assert not signature_is_valid(
        Record.model_validate({**rec.to_dict(), "signature": raw}), signer.public_key
    )


def test_signing_requires_exact_fields_and_a_key(signer) -> None:  # type: ignore[no-untyped-def]
    short = unsigned()
    del short["seq"]
    with pytest.raises(ValueError):
        sign_record(short, signer)
    with pytest.raises(ValueError):
        sign_record({**unsigned(), "extra": 1}, signer)
    from veritrace.pki import Identity, PkiError

    with pytest.raises(PkiError):
        sign_record(unsigned(), Identity(signer.certificate))


def test_malformed_signature_hex_is_not_valid(signer) -> None:  # type: ignore[no-untyped-def]
    rec = sign_record(unsigned(), signer)
    short = copy.deepcopy(rec.to_dict())
    short["signature"] = "00" * 64
    assert not signature_is_valid(Record.model_validate(short), signer.public_key)
