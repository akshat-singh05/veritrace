"""Phase 2 acceptance: the verifier rejects every kind of tampering.

Each test builds a genuine signed chain, then plays the attacker described in the threat model
(T3: someone with write access to the database file but not to the enforcer's key) and checks
that the verifier reports a finding. A clean chain must verify with no findings.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from veritrace.auditor import Report, Verifier
from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki import Identity, LocalCA, TrustStore
from veritrace.policy import Event, Monitor, Policy, load_policy
from veritrace.record import GENESIS_HASH, Record, RecordStore, StoredRecord, sign_record
from veritrace.record.recorder import Recorder

from .conftest import World, build_chain, make_clock

N = 5  # length of the scripted chain


def verify(path: Path, world: World, policy: Policy, trust: TrustStore | None = None) -> Report:
    with RecordStore(path, read_only=True) as store:
        return Verifier(policy, trust or world.trust).verify_all(store)


def unsigned_after(prev: Record, **over: object) -> dict[str, object]:
    """Fields for a record that correctly extends ``prev`` (callers then change one thing)."""
    base: dict[str, object] = {
        **prev.unsigned_dict(),
        "seq": prev.seq + 1,
        "prev_record_hash": prev.record_hash(),
        "prev_state_digest": prev.next_state_digest,
        "timestamp": prev.timestamp + 1,
    }
    base.update(over)
    return base


def insert_row(raw: sqlite3.Connection, record: Record, event: Event) -> None:
    """Insert a row the way an attacker with raw SQL access would, bypassing the writer."""
    raw.execute(
        "INSERT INTO records (seq, record_hash, record, event) VALUES (?, ?, ?, ?)",
        (
            record.seq,
            sha256_hex(record.canonical_bytes()),
            record.canonical_bytes(),
            canonical_json(event.canonical()),
        ),
    )


# ---------------------------------------------------------------------------- baseline
def test_clean_chain_verifies_fully(chain_path: Path, world: World, email_policy: Policy) -> None:
    report = verify(chain_path, world, email_policy)
    assert report.ok and report.records_checked == N and report.findings == []
    with RecordStore(chain_path, read_only=True) as store:
        verifier = Verifier(email_policy, world.trust)
        for seq in range(N):
            assert verifier.verify_record(store, seq).ok


def test_verify_record_is_constant_work_in_chain_length(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "long.db"
    build_chain(world, email_policy, path, n=60)

    class CountingStore(RecordStore):
        reads = 0

        def get(self, seq: int) -> StoredRecord | None:
            CountingStore.reads += 1
            return super().get(seq)

        def iter_rows(self, start: int = 0):  # type: ignore[no-untyped-def]
            raise AssertionError("verify_record must not scan the chain")

    with CountingStore(path, read_only=True) as store:
        report = Verifier(email_policy, world.trust).verify_record(store, 45)
    assert report.ok and report.records_checked == 1
    assert CountingStore.reads == 2  # the record and its immediate predecessor, nothing more


def test_verify_record_reports_missing_seq(
    chain_path: Path, world: World, email_policy: Policy
) -> None:
    with RecordStore(chain_path, read_only=True) as store:
        report = Verifier(email_policy, world.trust).verify_record(store, 99)
    assert report.codes == {"missing"}


# ------------------------------------------------------------- single-byte modification
@pytest.mark.parametrize("column", ["record", "event", "record_hash"])
@pytest.mark.parametrize("mask", [0x01, 0x20, 0xFF])
def test_any_single_byte_change_is_detected(
    chain_path: Path,
    raw_db: sqlite3.Connection,
    world: World,
    email_policy: Policy,
    column: str,
    mask: int,
) -> None:
    seq = 2  # a middle record, so both a predecessor and a successor exist
    original = raw_db.execute(f"SELECT {column} FROM records WHERE seq = ?", (seq,)).fetchone()[0]
    data = original if isinstance(original, bytes) else original.encode()
    undetected: list[int] = []
    with RecordStore(chain_path, read_only=True) as store:
        verifier = Verifier(email_policy, world.trust)
        for pos in range(len(data)):
            mutated = bytearray(data)
            mutated[pos] ^= mask
            value: bytes | str = bytes(mutated)
            if column == "record_hash":
                try:
                    value = bytes(mutated).decode("ascii")
                except UnicodeDecodeError:
                    value = bytes(mutated).decode("latin-1")
            raw_db.execute(f"UPDATE records SET {column} = ? WHERE seq = ?", (value, seq))
            if verifier.verify_record(store, seq).ok or verifier.verify_all(store).ok:
                undetected.append(pos)
        raw_db.execute(f"UPDATE records SET {column} = ? WHERE seq = ?", (original, seq))
        assert verifier.verify_all(store).ok  # restored data is clean again
    assert undetected == [], f"{column}: byte positions with undetected changes: {undetected}"


def test_a_change_in_a_neighbours_bytes_breaks_the_chain(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """Editing record 1 is caught at record 2 too, because 2 commits to the hash of 1."""
    row = raw_db.execute("SELECT record FROM records WHERE seq = 1").fetchone()[0]
    changed = bytearray(row)
    changed[10] ^= 0x01
    raw_db.execute("UPDATE records SET record = ? WHERE seq = 1", (bytes(changed),))
    report = verify(chain_path, world, email_policy)
    assert {f.seq for f in report.findings} >= {1, 2}
    assert "chain" in report.codes


# --------------------------------------------------------------- deletion and reordering
def test_deleted_middle_record_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    raw_db.execute("DELETE FROM records WHERE seq = 2")
    report = verify(chain_path, world, email_policy)
    assert not report.ok and {"seq_gap", "chain"} <= report.codes


def test_deleted_first_record_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    raw_db.execute("DELETE FROM records WHERE seq = 0")
    assert {"seq_gap", "chain"} <= verify(chain_path, world, email_policy).codes


def test_verify_record_notices_a_missing_predecessor(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    raw_db.execute("DELETE FROM records WHERE seq = 2")
    with RecordStore(chain_path, read_only=True) as store:
        assert "chain" in Verifier(email_policy, world.trust).verify_record(store, 3).codes


def test_reordered_records_are_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    rows = raw_db.execute("SELECT seq, record_hash, record, event FROM records").fetchall()
    by_seq = {r[0]: r for r in rows}
    raw_db.execute("DELETE FROM records WHERE seq IN (1, 2)")
    for new_seq, old in ((1, by_seq[2]), (2, by_seq[1])):  # swap the two rows' positions
        raw_db.execute(
            "INSERT INTO records (seq, record_hash, record, event) VALUES (?, ?, ?, ?)",
            (new_seq, old[1], old[2], old[3]),
        )
    report = verify(chain_path, world, email_policy)
    assert not report.ok and {"seq", "chain"} <= report.codes


def test_duplicated_record_replayed_at_the_end_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    row = raw_db.execute("SELECT record_hash, record, event FROM records WHERE seq = 1").fetchone()
    raw_db.execute(
        "INSERT INTO records (seq, record_hash, record, event) VALUES (?, ?, ?, ?)",
        (N, row[0] + "x", row[1], row[2]),
    )
    assert {"seq", "chain"} <= verify(chain_path, world, email_policy).codes


def test_tail_truncation_is_a_known_gap_until_anchoring(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """A hash chain alone cannot show that the LAST records were removed.

    This is the documented limit (threat model section 5, item 4). It is closed in Phase 7 by
    anchoring Merkle roots outside the store, and in Phase 6 by matching tool receipts. This
    test pins the current behaviour so the gap is never forgotten or silently claimed solved.
    """
    raw_db.execute("DELETE FROM records WHERE seq = 4")
    report = verify(chain_path, world, email_policy)
    assert report.ok and report.records_checked == N - 1


# --------------------------------------------------------------- forgery and wrong keys
def tip_of(path: Path) -> tuple[Record, Event]:
    """The last stored record and the event it decided."""
    with RecordStore(path, read_only=True) as store:
        row = store.tip()
    assert row is not None
    return Record.model_validate_json(row.record_bytes), Event.from_dict(
        json.loads(row.event_bytes)
    )


def state_after_tip(policy: Policy, path: Path):  # type: ignore[no-untyped-def]
    """The monitor state that a correct next record must start from."""
    tip, tip_event = tip_of(path)
    monitor = Monitor(policy)
    return monitor.step(monitor.state_from_canonical(tip.serialized_prev_state), tip_event).state


def forged_next(
    world: World, policy: Policy, chain_path: Path, signer: Identity, **over: object
) -> tuple[Record, Event]:
    tip, _ = tip_of(chain_path)
    event = Event.tool_call("read_file", {"path": "workspace/x"})
    after_tip = state_after_tip(policy, chain_path)
    result = Monitor(policy).step(after_tip, event)
    fields = unsigned_after(
        tip,
        serialized_prev_state=after_tip.canonical(),
        prev_state_digest=after_tip.digest(),
        event_digest=event.digest(),
        verdict=result.decision.verdict.value,
        next_state_digest=result.state.digest(),
        agent_cert_id=world.agent.cert_id,
    )
    fields.update(over)  # callers override exactly the field they want to falsify
    return sign_record(fields, signer), event


def test_forged_record_signed_with_an_attackers_own_key_is_rejected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    attacker = LocalCA.create().issue("enforcer", "evil")
    # Claim the real enforcer's cert id but sign with the attacker's key.
    rec, event = forged_next(
        world, email_policy, chain_path, attacker, enforcer_cert_id=world.enforcer.cert_id
    )
    insert_row(raw_db, rec, event)
    report = verify(chain_path, world, email_policy)
    assert report.codes == {"signature"} and {f.seq for f in report.findings} == {N}


def test_forged_record_with_an_untrusted_certificate_is_rejected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    attacker = LocalCA.create().issue("enforcer", "evil")  # a different, untrusted CA
    rec, event = forged_next(
        world, email_policy, chain_path, attacker, enforcer_cert_id=attacker.cert_id
    )
    insert_row(raw_db, rec, event)
    assert verify(chain_path, world, email_policy).codes == {"enforcer_cert"}


def test_record_signed_by_a_trusted_non_enforcer_key_is_rejected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """A genuine, CA-issued agent certificate must not be accepted as an enforcer."""
    rec, event = forged_next(
        world, email_policy, chain_path, world.agent, enforcer_cert_id=world.agent.cert_id
    )
    insert_row(raw_db, rec, event)
    report = verify(chain_path, world, email_policy)
    assert report.codes == {"enforcer_cert"}
    assert "role" in report.findings[0].detail


def test_records_checked_against_the_wrong_trust_anchor_fail(
    chain_path: Path, world: World, email_policy: Policy
) -> None:
    other = LocalCA.create()
    report = verify(chain_path, world, email_policy, trust=TrustStore(other.certificate))
    assert {"enforcer_cert", "agent_cert"} <= report.codes


def test_wrong_policy_hash_is_detected(chain_path: Path, world: World) -> None:
    other = load_policy("DEFAULT ALLOW")
    report = verify(chain_path, world, other)
    assert "policy" in report.codes and not report.ok
    # also: a policy that differs in one rule only
    edited = load_policy(
        (Path(__file__).resolve().parent.parent / "policies/email/no_exfiltration.policy")
        .read_text(encoding="utf-8")
        .replace("customers/*", "customers/**")
    )
    assert "policy" in verify(chain_path, world, edited).codes


def test_cert_not_valid_at_the_record_time_is_rejected(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    short = world.ca.issue(
        "enforcer", "short", now=datetime.now(UTC) - timedelta(days=30), valid_days=1
    )
    trust = TrustStore(world.ca.certificate)
    for identity in (short, world.agent, world.approver):
        trust.add(identity.certificate)
    path = tmp_path / "r.db"
    with RecordStore(path) as store:  # certificate expired 29 days before "now"
        Recorder(store, email_policy, short, clock=make_clock()).record(
            Event.tool_call("read_file", {"path": "a"}), world.agent.cert_id
        )
    assert "enforcer_cert" in verify(path, world, email_policy, trust=trust).codes


# ------------------------------------- an enforcer that signs the wrong thing (element 5)
def test_genuinely_signed_but_wrong_verdict_is_caught_by_replay(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """The signature is real, but the policy would have said DENY. Only replay catches this."""
    tip, _ = tip_of(chain_path)
    rec, event = forged_next(world, email_policy, chain_path, world.enforcer)
    assert rec.verdict == "ALLOW"
    lie = sign_record({**rec.unsigned_dict(), "verdict": "DENY"}, world.enforcer)
    assert lie.seq == tip.seq + 1
    insert_row(raw_db, lie, event)
    report = verify(chain_path, world, email_policy)
    assert report.codes == {"replay"} and "policy gives ALLOW" in report.findings[0].detail


def test_genuinely_signed_but_wrong_next_state_is_caught_by_replay(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    rec, event = forged_next(
        world, email_policy, chain_path, world.enforcer, next_state_digest="00" * 32
    )
    insert_row(raw_db, rec, event)
    assert verify(chain_path, world, email_policy).codes == {"replay"}


def test_tampered_state_with_matching_digest_still_fails(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """Edit serialized_prev_state AND prev_state_digest consistently: now the signature breaks."""
    with RecordStore(chain_path, read_only=True) as store:
        row = store.get(3)
    assert row is not None
    rec = Record.model_validate_json(row.record_bytes)
    monitor = Monitor(email_policy)
    other_state = monitor.initial_state()  # a different but perfectly valid state
    edited = Record.model_validate(
        {
            **rec.to_dict(),
            "serialized_prev_state": other_state.canonical(),
            "prev_state_digest": other_state.digest(),
        }
    )
    raw_db.execute(
        "UPDATE records SET record = ?, record_hash = ? WHERE seq = 3",
        (edited.canonical_bytes(), sha256_hex(edited.canonical_bytes())),
    )
    assert "signature" in verify(chain_path, world, email_policy).codes


def test_state_that_does_not_follow_from_the_predecessor_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """A correctly signed record that starts from a state the chain never reached."""
    tip, _ = tip_of(chain_path)
    init = Monitor(email_policy).initial_state()
    event = Event.tool_call("read_file", {"path": "a"})
    result = Monitor(email_policy).step(init, event)
    fields = unsigned_after(
        tip,
        serialized_prev_state=init.canonical(),
        prev_state_digest=init.digest(),
        event_digest=event.digest(),
        verdict=result.decision.verdict.value,
        next_state_digest=result.state.digest(),
        agent_cert_id=world.agent.cert_id,
    )
    insert_row(raw_db, sign_record(fields, world.enforcer), event)
    assert verify(chain_path, world, email_policy).codes == {"state_link"}


def test_first_record_must_use_genesis_hash_and_initial_state(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    event = Event.tool_call("read_file", {"path": "customers/a"})
    monitor = Monitor(email_policy)
    mid = monitor.step(monitor.initial_state(), event).state  # not the initial state
    result = monitor.step(mid, event)
    fields = {
        "seq": 0,
        "prev_record_hash": "11" * 32,  # not GENESIS
        "policy_hash": email_policy.policy_hash,
        "prev_state_digest": mid.digest(),
        "serialized_prev_state": mid.canonical(),
        "event_digest": event.digest(),
        "verdict": result.decision.verdict.value,
        "next_state_digest": result.state.digest(),
        "timestamp": make_clock()(),
        "enforcer_cert_id": world.enforcer.cert_id,
        "agent_cert_id": world.agent.cert_id,
    }
    rec = sign_record(fields, world.enforcer)
    with RecordStore(path) as store:
        conn = store._db
        conn.execute("DROP TRIGGER records_no_update")
        insert_row(conn, rec, event)
    report = verify(path, world, email_policy)
    assert {"chain", "genesis_state"} <= report.codes
    assert GENESIS_HASH != "11" * 32


def test_timestamp_going_backwards_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    rec, event = forged_next(world, email_policy, chain_path, world.enforcer)
    early = sign_record(
        {**rec.unsigned_dict(), "timestamp": rec.timestamp - 10_000}, world.enforcer
    )
    insert_row(raw_db, early, event)
    assert verify(chain_path, world, email_policy).codes == {"time"}


def test_wrong_principal_role_for_the_event_kind_is_detected(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    """An approval event must come from an approver; an agent must not be able to 'approve'."""
    tip, _ = tip_of(chain_path)
    monitor = Monitor(email_policy)
    state = state_after_tip(email_policy, chain_path)
    approval = Event.approval({"action": "send_email"})
    result = monitor.step(state, approval)
    fields = unsigned_after(
        tip,
        serialized_prev_state=state.canonical(),
        prev_state_digest=state.digest(),
        event_digest=approval.digest(),
        verdict=result.decision.verdict.value,
        next_state_digest=result.state.digest(),
        agent_cert_id=world.agent.cert_id,  # an AGENT presenting an approval
    )
    insert_row(raw_db, sign_record(fields, world.enforcer), approval)
    report = verify(chain_path, world, email_policy)
    assert report.codes == {"agent_cert"}


# ------------------------------------------------------------------------- robustness
def test_garbage_rows_never_crash_the_verifier(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    verifier = Verifier(email_policy, world.trust)
    for garbage in (b"", b"\xff\xfe", b"[]", b"null", b'{"seq": 1}', b"{" * 50, b"NaN"):
        row = StoredRecord(0, "x", garbage, garbage)
        findings = verifier.check_row(row, None, 0)
        assert findings, garbage


def test_findings_name_the_record(
    chain_path: Path, raw_db: sqlite3.Connection, world: World, email_policy: Policy
) -> None:
    raw_db.execute("UPDATE records SET event = x'7b7d' WHERE seq = 3")
    report = verify(chain_path, world, email_policy)
    assert {f.seq for f in report.findings} == {3}
    assert all(f.detail for f in report.findings)
