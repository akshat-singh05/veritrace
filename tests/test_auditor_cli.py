"""Auditor commands, receipt matching and Merkle anchoring (Phases 6 and 7)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace.adapter.tool_adapter import ToolAdapter
from veritrace.anchor.__main__ import main as anchor_cli
from veritrace.anchor.log import anchor_pending, read_lines
from veritrace.anchor.merkle import inclusion_proof, root, verify_inclusion
from veritrace.auditor.__main__ import main as audit
from veritrace.auditor.anchors import check_proof, load_anchors, prove, verify_anchors
from veritrace.auditor.matching import match_receipts
from veritrace.gateway.interceptor import Interceptor
from veritrace.gateway.tokens import TokenIssuer
from veritrace.pki import TrustStore, cert_id, load_identity
from veritrace.pki.__main__ import init_demo
from veritrace.pki.keys import load_certificate, load_named_identity
from veritrace.policy import load_policy_file
from veritrace.record import RecordStore
from veritrace.record.capability import sign_receipt
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.recorder import Recorder

from .conftest import ROOT, make_clock

POLICY_FILE = ROOT / "eval" / "demo" / "assistant.policy"


class Log:
    """A real gateway + adapter run on disk, with its own demo keys."""

    def __init__(self, tmp: Path, calls: int = 10) -> None:
        self.tmp = tmp
        self.keys, self.db = tmp / "keys", tmp / "r.db"
        self.adapter_db, self.anchors = tmp / "a.db", tmp / "anchors.jsonl"
        init_demo(self.keys)
        self.enforcer = load_named_identity(self.keys, "enforcer", "enforcer-1")
        self.tool = load_identity(
            self.keys / "identities" / "tool-adapter-1.key.pem",
            self.keys / "identities" / "tool-adapter-1.cert.pem",
        )
        agent = cert_id(load_certificate(self.keys / "identities" / "agent-agent-1.cert.pem"))
        self.trust = TrustStore.from_keys_dir(self.keys)
        with RecordStore(self.db) as records, ReceiptStore(self.adapter_db) as receipts:
            recorder = Recorder(
                records, load_policy_file(POLICY_FILE), self.enforcer, clock=make_clock()
            )
            gateway = Interceptor(recorder, agent, TokenIssuer(self.enforcer, self.tool.cert_id))
            adapter = ToolAdapter(self.tool, self.trust, receipts)
            adapter.register("read_file", lambda path: path)
            for i in range(calls):
                folder = "workspace" if i % 3 else "/etc"  # every third call is denied
                args = {"path": f"{folder}/{i}"}
                out = gateway.decide("read_file", args)
                if out.allowed:
                    adapter.execute("read_file", args, out.token)

    def run(self, command: str, *extra: str) -> int:
        argv = [command, *extra, "--db", str(self.db), "--keys", str(self.keys)]
        return audit(argv)

    def records(self) -> RecordStore:
        return RecordStore(self.db, read_only=True)

    def edit(self, database: Path, *statements: str) -> None:
        raw = sqlite3.connect(database, isolation_level=None)
        for table in ("records", "receipts", "claims"):
            raw.execute(f"DROP TRIGGER IF EXISTS {table}_no_update")
            raw.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete")
        for statement in statements:
            raw.execute(statement)
        raw.close()

    def match_codes(self) -> set[str]:
        with self.records() as records, ReceiptStore(self.adapter_db, read_only=True) as receipts:
            return match_receipts(records, receipts, self.trust).codes


@pytest.fixture
def log(tmp_path: Path) -> Log:
    return Log(tmp_path)


def test_all_commands_pass_on_an_honest_log(log: Log, capsys: pytest.CaptureFixture[str]) -> None:
    policy = ["--policy", str(POLICY_FILE)]
    assert log.run("verify-all", *policy) == 0
    assert log.run("verify-record", "4", *policy) == 0
    assert log.run("spot-check", "--sample", "5", "--seed", "1", *policy) == 0
    assert "5 record(s) checked" in capsys.readouterr().out
    assert log.run("match-receipts", "--receipts", str(log.adapter_db)) == 0
    args = ["--db", str(log.db), "--log", str(log.anchors), "--keys", str(log.keys)]
    assert anchor_cli([*args, "--enforcer", "enforcer-1", "--batch", "4", "--flush"]) == 0
    assert log.run("verify-anchors", "--anchors", str(log.anchors)) == 0
    capsys.readouterr()
    assert log.run("prove", "6", "--anchors", str(log.anchors)) == 0
    proof = json.loads(capsys.readouterr().out)
    assert proof["batch"] == 1 and proof["index"] == 2


def test_cli_exit_codes_for_findings_and_unrunnable_audits(log: Log, tmp_path: Path) -> None:
    policy = ["--policy", str(POLICY_FILE)]
    assert log.run("verify-record", "99", *policy) == 1
    assert log.run("verify-all", "--policy", str(tmp_path / "none")) == 2
    assert log.run("verify-anchors", "--anchors", str(tmp_path / "none")) == 2
    assert audit(["verify-all", "--db", str(tmp_path / "no.db"), *policy]) == 2
    with pytest.raises(SystemExit):
        log.run("spot-check", *policy)
    assert anchor_cli(["--db", "x", "--log", "y", "--enforcer", "nobody"]) == 1


def test_deleted_record_with_surviving_receipt_is_found(log: Log) -> None:
    log.edit(log.db, "DELETE FROM records WHERE seq = 8")
    assert "orphan_receipt" in log.match_codes()


def test_tail_deletion_of_an_executed_call_is_found_by_receipts_not_by_the_chain(
    log: Log,
) -> None:
    log.edit(log.db, "DELETE FROM records WHERE seq >= 8")
    assert log.run("verify-all", "--policy", str(POLICY_FILE)) == 0  # the documented gap
    assert "orphan_receipt" in log.match_codes()


def test_missing_and_tampered_receipts_are_found(log: Log) -> None:
    log.edit(log.adapter_db, "DELETE FROM receipts WHERE id = 1")
    assert log.match_codes() == {"missing_receipt"}
    log.edit(log.adapter_db, "UPDATE receipts SET receipt = x'7b7d' WHERE id = 2")
    assert "receipt_malformed" in log.match_codes()


def test_receipts_that_disagree_with_their_record_are_found(log: Log) -> None:
    with ReceiptStore(log.adapter_db, read_only=True) as store:
        first = json.loads(next(store.iter_raw()))
    with log.records() as records:
        denied = records.get(0)
    assert denied is not None
    base: dict[str, Any] = {k: v for k, v in first.items() if k != "signature"}
    with ReceiptStore(log.adapter_db) as store:
        store.add(sign_receipt(base, log.tool))  # the same execution twice
        store.add(sign_receipt({**base, "tool": "send_email"}, log.tool))
        store.add(sign_receipt({**base, "record_hash": denied.record_hash, "seq": 0}, log.tool))
        store.add(sign_receipt({**base, "adapter_cert_id": "0" * 64}, log.tool))
    assert log.match_codes() == {
        "duplicate_receipt",
        "receipt_mismatch",
        "executed_without_allow",
        "receipt_signature",
    }


# ----------------------------------------------------------------------------- anchoring
@settings(max_examples=60, deadline=None)
@given(st.lists(st.binary(min_size=1, max_size=8), min_size=1, max_size=40), st.data())
def test_merkle_proofs_verify_and_only_for_their_item(items: list[bytes], data: Any) -> None:
    index = data.draw(st.integers(0, len(items) - 1))
    proof, top = inclusion_proof(items, index), root(items)
    assert verify_inclusion(items[index], index, len(items), proof, top)
    assert not verify_inclusion(items[index] + b"x", index, len(items), proof, top)
    assert not verify_inclusion(items[index], index, len(items), [*proof, top], top)
    if proof:
        assert not verify_inclusion(items[index], index, len(items), proof[:-1], top)


def test_merkle_edge_cases() -> None:
    with pytest.raises(ValueError):
        root([])
    with pytest.raises(IndexError):
        inclusion_proof([b"a"], 1)
    assert not verify_inclusion(b"a", 2, 1, [], root([b"a"]))


def test_every_record_has_a_proof_against_its_anchored_root(log: Log) -> None:
    with log.records() as records:
        first = anchor_pending(records, log.anchors, log.enforcer, batch_size=4)
        assert [a.size for a in first] == [4, 4]  # the last two wait for a full batch
        with pytest.raises(ValueError, match="not anchored"):
            prove(records, log.anchors, log.trust, 9)
        assert [a.size for a in anchor_pending(records, log.anchors, log.enforcer, flush=True)] == [
            2
        ]
        anchors, findings = load_anchors(log.anchors, log.trust)
        assert not findings
        for row in records.iter_rows():
            proof = prove(records, log.anchors, log.trust, row.seq)
            trusted_root = anchors[proof["batch"]].root
            assert check_proof(row.record_bytes, proof, trusted_root)
            assert not check_proof(row.record_bytes + b" ", proof, trusted_root)
        with pytest.raises(ValueError):
            anchor_pending(records, log.anchors, log.enforcer, batch_size=0)


def anchored(log: Log) -> set[str]:
    with log.records() as records:
        return verify_anchors(records, log.anchors, log.trust).codes


def test_anchoring_catches_truncation_and_edits(log: Log) -> None:
    with log.records() as records:
        anchor_pending(records, log.anchors, log.enforcer, batch_size=5)
    assert anchored(log) == set()
    log.edit(log.db, "DELETE FROM records WHERE seq = 9")
    assert anchored(log) == {"anchored_record_missing"}
    with log.records() as records, pytest.raises(ValueError, match="missing"):
        prove(records, log.anchors, log.trust, 7)
    log.edit(log.db, "UPDATE records SET record = x'7b7d' WHERE seq = 1")
    assert "anchor_root" in anchored(log)


def test_a_rewritten_anchor_log_is_rejected(log: Log) -> None:
    with log.records() as records:
        anchor_pending(records, log.anchors, log.enforcer, batch_size=5)
    lines = read_lines(log.anchors)
    log.anchors.write_bytes(lines[1] + b"\n")  # first batch removed
    assert anchored(log) == {"anchor_chain"}
    log.anchors.write_bytes(lines[0].replace(b'"size":5', b'"size":4') + b"\n")
    assert anchored(log) == {"anchor_invalid"}
