"""Append-only store and the recorder that feeds it."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from veritrace.auditor import Verifier
from veritrace.policy import Event, Policy, load_policy
from veritrace.record import GENESIS_HASH, Record, RecordStore, StoreError, sign_record
from veritrace.record.recorder import Recorder, RecorderError

from .conftest import World, build_chain, make_clock, scripted_events


def open_recorder(world: World, policy: Policy, store: RecordStore, **kw) -> Recorder:  # type: ignore[no-untyped-def]
    return Recorder(store, policy, kw.pop("enforcer", world.enforcer), clock=make_clock(), **kw)


# ------------------------------------------------------------------------------ store
def test_store_uses_wal_and_persists_across_reopen(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    results = build_chain(world, email_policy, path)
    with RecordStore(path) as store:
        assert store._db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert store.count() == len(results)
        tip = store.tip()
        assert tip is not None and tip.record_hash == results[-1].record_hash
        assert [r.seq for r in store.iter_rows()] == list(range(len(results)))
        assert [r.seq for r in store.iter_rows(start=3)] == [3, 4]
        assert store.get(2) is not None and store.get(99) is None


def test_store_refuses_update_and_delete(chain_path: Path) -> None:
    with sqlite3.connect(chain_path) as raw:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            raw.execute("UPDATE records SET record = x'00' WHERE seq = 0")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            raw.execute("DELETE FROM records WHERE seq = 0")
    raw.close()


def test_store_rejects_records_that_do_not_extend_the_tip(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    results = build_chain(world, email_policy, path)
    event = scripted_events(world)[len(results) - 1][0]  # the event the tip record decided
    good = results[-1].record
    with RecordStore(path) as store:
        n = store.count()
        for bad in (
            {"seq": good.seq},  # duplicate seq
            {"seq": n + 1},  # gap
            {"prev_record_hash": GENESIS_HASH, "seq": n},  # wrong link
        ):
            forged = sign_record({**good.unsigned_dict(), **bad}, world.enforcer)
            with pytest.raises(StoreError, match="extend"):
                store.append(forged, event)
        assert store.count() == n  # nothing was added


def test_store_rejects_event_that_does_not_match_digest(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    with RecordStore(path) as store:
        recorder = open_recorder(world, email_policy, store)
        event, principal = scripted_events(world)[0]
        rec = recorder.record(event, principal).record
        nxt = sign_record(
            {**rec.unsigned_dict(), "seq": 1, "prev_record_hash": rec.record_hash()}, world.enforcer
        )
        with pytest.raises(StoreError, match="event_digest"):
            store.append(nxt, Event.tool_call("something_else"))


def test_read_only_store_cannot_append_and_missing_dir_fails(
    tmp_path: Path, world: World, email_policy: Policy, chain_path: Path
) -> None:
    with RecordStore(chain_path, read_only=True) as ro:
        record = Record.model_validate_json(ro.get(0).record_bytes)  # type: ignore[union-attr]
        with pytest.raises(StoreError, match="read-only"):
            ro.append(record, Event.tool_call("x"))
    with pytest.raises(StoreError):
        RecordStore(tmp_path / "nope" / "r.db")
    with pytest.raises(StoreError):
        RecordStore(tmp_path / "absent.db", read_only=True)


# --------------------------------------------------------------------------- recorder
def test_every_decision_is_recorded_with_a_linked_chain(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    results = build_chain(world, email_policy, tmp_path / "r.db")
    assert [r.decision.verdict.value for r in results] == [
        "ALLOW",
        "DENY",
        "ALLOW",
        "ALLOW",
        "ALLOW",
    ]
    assert [r.record.verdict for r in results] == [r.decision.verdict.value for r in results]
    assert [r.record.seq for r in results] == [0, 1, 2, 3, 4]
    assert results[0].record.prev_record_hash == GENESIS_HASH
    for before, after in zip(results, results[1:], strict=False):
        assert after.record.prev_record_hash == before.record_hash
        assert after.record.prev_state_digest == before.record.next_state_digest
        assert after.record.timestamp >= before.record.timestamp
    assert {r.record.policy_hash for r in results} == {email_policy.policy_hash}
    assert {r.record.enforcer_cert_id for r in results} == {world.enforcer.cert_id}
    assert results[3].record.agent_cert_id == world.approver.cert_id  # the approval event


def test_escalate_verdict_is_recorded_too(tmp_path: Path, world: World) -> None:
    policy = load_policy("DEFAULT DENY\nESCALATE pay(amount > 100)\nALLOW pay(amount <= 100)")
    with RecordStore(tmp_path / "r.db") as store:
        rec = open_recorder(world, policy, store)
        out = rec.record(Event.tool_call("pay", {"amount": 500}), world.agent.cert_id)
    assert out.record.verdict == "ESCALATE"


def test_timestamps_never_go_backwards(tmp_path: Path, world: World, email_policy: Policy) -> None:
    times = iter([2_000_000_000_000, 1_000_000_000_000, 3_000_000_000_000])
    with RecordStore(tmp_path / "r.db") as store:
        rec = Recorder(store, email_policy, world.enforcer, clock=lambda: next(times))
        stamps = [
            rec.record(
                Event.tool_call("read_file", {"path": "a"}), world.agent.cert_id
            ).record.timestamp
            for _ in range(3)
        ]
    assert stamps == sorted(stamps) and stamps[1] == stamps[0]


def test_restart_continues_chain_and_state(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    first_half = scripted_events(world)[:2]  # read customers, then DENIED external email
    with RecordStore(path) as store:
        rec = open_recorder(world, email_policy, store)
        for event, principal in first_half:
            rec.record(event, principal)
    with RecordStore(path) as store:  # a fresh process: must rebuild state from the tip alone
        rec = open_recorder(world, email_policy, store)
        assert rec.next_seq == 2
        out = rec.record(Event.tool_call("send_email", {"to": "x@evil.test"}), world.agent.cert_id)
        assert out.record.seq == 2 and out.record.verdict == "DENY"  # state survived the restart
    with RecordStore(path, read_only=True) as ro:
        assert Verifier(email_policy, world.trust).verify_all(ro).ok


def test_recorder_refuses_wrong_policy_wrong_enforcer_or_agent_identity(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    build_chain(world, email_policy, path)
    other_policy = load_policy("DEFAULT ALLOW")
    other_enforcer = world.ca.issue("enforcer", "enforcer-2")
    with RecordStore(path) as store:
        with pytest.raises(RecorderError, match="different policy"):
            Recorder(store, other_policy, world.enforcer)
        with pytest.raises(RecorderError, match="not signed by this enforcer"):
            Recorder(store, email_policy, other_enforcer)
    with RecordStore(tmp_path / "x.db") as store:
        for bad in (world.agent, world.approver):  # wrong role
            with pytest.raises(RecorderError, match="enforcer identity"):
                Recorder(store, email_policy, bad)
        from veritrace.pki import Identity

        with pytest.raises(RecorderError):
            Recorder(store, email_policy, Identity(world.enforcer.certificate))  # no key


def test_recorder_refuses_a_tip_that_does_not_reproduce_itself(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    with RecordStore(path) as store:
        rec = open_recorder(world, email_policy, store)
        event, principal = scripted_events(world)[0]
        good = rec.record(event, principal).record
        # An enforcer-signed record whose next_state_digest is wrong (e.g. a buggy enforcer).
        lie = sign_record(
            {
                **good.unsigned_dict(),
                "seq": 1,
                "prev_record_hash": good.record_hash(),
                "next_state_digest": "00" * 32,
            },
            world.enforcer,
        )
        store.append(lie, event)
    with RecordStore(path) as store, pytest.raises(RecorderError, match="reproduce"):
        open_recorder(world, email_policy, store)


def test_failed_append_fails_closed_and_leaves_no_gap(
    tmp_path: Path, world: World, email_policy: Policy, monkeypatch: pytest.MonkeyPatch
) -> None:
    with RecordStore(tmp_path / "r.db") as store:
        rec = open_recorder(world, email_policy, store)
        event, principal = scripted_events(world)[0]
        rec.record(event, principal)
        real_append = store.append

        def broken(*_a: object, **_k: object) -> str:
            raise StoreError("disk full")

        monkeypatch.setattr(store, "append", broken)
        with pytest.raises(RecorderError, match="disk full"):
            rec.record(event, principal)
        assert store.count() == 1 and rec.next_seq == 1  # nothing recorded, no seq burned
        monkeypatch.setattr(store, "append", real_append)
        assert rec.record(event, principal).record.seq == 1  # recovers cleanly


def test_unusable_agent_id_fails_closed(tmp_path: Path, world: World, email_policy: Policy) -> None:
    with RecordStore(tmp_path / "r.db") as store:
        rec = open_recorder(world, email_policy, store)
        with pytest.raises(RecorderError):
            rec.record(Event.tool_call("read_file", {"path": "a"}), "not-a-cert-id")
        assert store.count() == 0 and rec.next_seq == 0


def test_concurrent_recording_gives_one_valid_chain(
    tmp_path: Path, world: World, email_policy: Policy
) -> None:
    path = tmp_path / "r.db"
    with RecordStore(path) as store:
        # sqlite connections are bound to their creating thread by default; share explicitly.
        store._db.close()
        store._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        rec = open_recorder(world, email_policy, store)
        errors: list[Exception] = []

        def work(i: int) -> None:
            try:
                for _ in range(5):
                    rec.record(Event.tool_call("read_file", {"path": f"f{i}"}), world.agent.cert_id)
            except Exception as exc:  # pragma: no cover - would fail the assertion below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors and store.count() == 20
    with RecordStore(path, read_only=True) as ro:
        assert Verifier(email_policy, world.trust).verify_all(ro).ok
