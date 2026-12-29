"""Escalation and signed approvals (Phase 5 acceptance)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from veritrace.auditor import Verifier
from veritrace.auditor.links import ApprovalLink, approval_links
from veritrace.escalation.__main__ import main as cli
from veritrace.escalation.queue import APPLIED, APPROVED, PENDING, ApprovalQueue, QueueError
from veritrace.escalation.service import (
    INVALID,
    ApprovalError,
    apply_approvals,
    approve,
    reject,
)
from veritrace.gateway.interceptor import Escalations, Interceptor
from veritrace.pki import LocalCA
from veritrace.pki.__main__ import init_demo
from veritrace.policy import Event, Monitor, StateError, Verdict, load_policy
from veritrace.record import RecordStore
from veritrace.record.approval import approval_event, sign_approval
from veritrace.record.recorder import Recorder

from .conftest import World, make_clock

POLICY = load_policy(
    """
    DEFAULT DENY
    DENY pay(amount > 10000)
    ESCALATE pay(amount > 100)
    ALLOW pay(amount <= 100)
    """
)
BIG = {"payee": "acme", "amount": 500}


class Rig:
    def __init__(self, world: World, tmp_path: Path) -> None:
        self.world = world
        self.store = RecordStore(tmp_path / "r.db")
        self.queue = ApprovalQueue(tmp_path / "a.db")
        self.recorder = Recorder(self.store, POLICY, world.enforcer, clock=make_clock())
        self.gateway = Interceptor(
            self.recorder, world.agent.cert_id, escalations=Escalations(self.queue, world.trust)
        )

    def verify(self) -> Any:
        return Verifier(POLICY, self.world.trust).verify_all(self.store)

    def close(self) -> None:
        self.store.close()
        self.queue.close()


@pytest.fixture
def rig(world: World, tmp_path: Path):  # type: ignore[no-untyped-def]
    r = Rig(world, tmp_path)
    yield r
    r.close()


def test_escalate_opens_one_pending_request(rig: Rig) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert not out.allowed and out.verdict is Verdict.ESCALATE and out.request_id
    assert out.request_id in out.message()
    again = rig.gateway.decide("pay", BIG)
    assert again.request_id == out.request_id  # no duplicate requests
    assert [r.status for r in rig.queue.with_status(PENDING)] == [PENDING]
    request = rig.queue.get(out.request_id)
    assert request is not None and request.tool == "pay" and request.args == BIG


def test_approval_unlocks_exactly_that_call_once_and_the_log_links_them(rig: Rig) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert out.request_id
    approve(rig.queue, out.request_id, rig.world.approver)
    retry = rig.gateway.decide("pay", BIG)
    assert retry.allowed and retry.reason == "approved"
    assert [r.id for r in rig.queue.with_status(APPLIED)] == [out.request_id]
    third = rig.gateway.decide("pay", BIG)  # the grant is used up
    assert third.verdict is Verdict.ESCALATE and not third.allowed
    assert approval_links(rig.store) == [ApprovalLink(1, 0, 2)]
    report = rig.verify()
    assert report.ok, report.findings


def test_approval_for_a_different_action_does_not_unlock(rig: Rig) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert out.request_id
    approve(rig.queue, out.request_id, rig.world.approver)
    for other in ({"payee": "acme", "amount": 501}, {"payee": "evil", "amount": 500}):
        got = rig.gateway.decide("pay", other)
        assert not got.allowed and got.verdict is Verdict.ESCALATE
    assert rig.gateway.decide("pay", BIG).allowed  # the approved one still works


def test_a_grant_never_overrides_deny() -> None:
    monitor = Monitor(POLICY)
    call = Event.tool_call("pay", {"amount": 50_000})
    granted = monitor.step(monitor.initial_state(), Event.approval({"call": call.digest()}))
    assert granted.state.grants == (call.digest(),)
    out = monitor.step(granted.state, call)
    assert out.decision.verdict is Verdict.DENY and out.state.grants == (call.digest(),)


def test_grant_state_roundtrips_and_is_strict() -> None:
    monitor = Monitor(POLICY)
    state = monitor.step(monitor.initial_state(), Event.approval({"call": "ab" * 32})).state
    assert monitor.state_from_canonical(state.canonical()) == state
    assert len(state.serialize()) <= POLICY.max_state_bytes()
    base = monitor.initial_state().canonical()
    for bad in ([], ["zz"], ["ab" * 32, "ab" * 32], ["cd" * 32, "ab" * 32], "x"):
        with pytest.raises(StateError):
            monitor.state_from_canonical({**base, "grants": bad})


def test_grants_are_bounded_and_fail_closed() -> None:
    policy = load_policy("LIMIT 2\nALLOW x()")
    monitor = Monitor(policy)
    state = monitor.initial_state()
    for i in range(2):
        state = monitor.step(state, Event.approval({"call": f"{i}" * 64})).state
    over = monitor.step(state, Event.approval({"call": "9" * 64}))
    assert over.decision.verdict is Verdict.DENY and over.state == state


def test_rejected_and_unknown_requests_cannot_be_approved(rig: Rig) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert out.request_id
    with pytest.raises(ApprovalError):
        approve(rig.queue, out.request_id, rig.world.agent)  # an agent is not an approver
    reject(rig.queue, out.request_id)
    for call in (
        lambda: approve(rig.queue, out.request_id or "", rig.world.approver),
        lambda: approve(rig.queue, "nope", rig.world.approver),
        lambda: reject(rig.queue, out.request_id or ""),
    ):
        with pytest.raises(ApprovalError):
            call()
    assert not rig.gateway.decide("pay", BIG).allowed


def test_forged_expired_or_redirected_approvals_are_not_applied(rig: Rig) -> None:
    outsider = LocalCA.create().issue("approver", "mallory")
    first = rig.gateway.decide("pay", BIG)
    second = rig.gateway.decide("pay", {**BIG, "amount": 700})
    third = rig.gateway.decide("pay", {**BIG, "amount": 900})
    assert first.request_id and second.request_id and third.request_id
    approve(rig.queue, first.request_id, outsider)  # untrusted key
    approve(rig.queue, second.request_id, rig.world.approver, ttl_ms=-1)  # already expired
    good = approve(rig.queue, third.request_id, rig.world.approver)
    # Someone with queue access swaps the request the approval is attached to.
    moved = good.model_copy(update={"call": "0" * 64})
    rig.queue._db.execute(
        "UPDATE requests SET approval = ? WHERE id = ?",
        (moved.canonical_bytes(), third.request_id),
    )
    assert apply_approvals(rig.queue, rig.recorder, rig.world.trust) == []
    assert len(rig.queue.with_status(INVALID)) == 3 and rig.queue.with_status(APPROVED) == []


def test_auditor_rejects_an_approval_the_enforcer_made_up(rig: Rig) -> None:
    """A compromised enforcer records an approval event without the approver's signature."""
    rig.recorder.record(Event.approval({"action": "pay"}), rig.world.approver.cert_id)
    assert rig.verify().codes == {"approval"}


@pytest.mark.parametrize("tamper", ["signer", "event", "missing"])
def test_auditor_checks_the_signed_approval(rig: Rig, tamper: str, tmp_path: Path) -> None:
    fields = {
        "action": "pay",
        "args": {},
        "request": None,
        "call": None,
        "approver_cert_id": rig.world.approver.cert_id,
        "issued_at": make_clock()(),
        "expires_at": make_clock()() + 600_000,
        "nonce": "cd" * 16,
    }
    signer = rig.world.agent if tamper == "signer" else rig.world.approver
    approval = sign_approval(fields, signer)
    event = approval_event(approval)
    if tamper == "event":
        event = Event.approval({**dict(event.args), "action": "delete"})
    body = None if tamper == "missing" else approval.canonical_bytes()
    rig.recorder.record(event, rig.world.approver.cert_id, attachment=body)
    assert rig.verify().codes == {"approval"}


def test_auditor_detects_reused_and_unrequested_approvals(rig: Rig) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert out.request_id
    approval = approve(rig.queue, out.request_id, rig.world.approver)
    for _ in range(2):  # the same signed approval recorded twice
        rig.recorder.record(
            approval_event(approval),
            approval.approver_cert_id,
            attachment=approval.canonical_bytes(),
        )
    assert rig.verify().codes == {"approval_reuse"}
    fields = {k: v for k, v in approval.to_dict().items() if k != "signature"}
    stray = sign_approval({**fields, "request": "1" * 64}, rig.world.approver)
    rig.recorder.record(
        approval_event(stray), stray.approver_cert_id, attachment=stray.canonical_bytes()
    )
    assert "approval_request" in rig.verify().codes


def test_attachments_are_append_only(rig: Rig, tmp_path: Path) -> None:
    out = rig.gateway.decide("pay", BIG)
    assert out.request_id
    approve(rig.queue, out.request_id, rig.world.approver)
    rig.gateway.decide("pay", BIG)
    raw = sqlite3.connect(tmp_path / "r.db")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        raw.execute("DELETE FROM attachments")
    raw.close()


def test_queue_failure_blocks_the_call(rig: Rig) -> None:
    rig.queue.close()
    out = rig.gateway.decide("pay", {"amount": 5})
    assert not out.allowed and out.verdict is None and rig.store.count() == 0
    with pytest.raises(QueueError):
        rig.queue.with_status(PENDING)


def test_cli_list_approve_reject(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keys, db = tmp_path / "keys", tmp_path / "q.db"
    init_demo(keys)
    assert cli(["list", "--db", str(db)]) == 1  # no queue yet
    with ApprovalQueue(db) as queue:
        a = queue.add("1" * 64, "2" * 64, "pay", {"amount": 500}, "3" * 64, 1)
        b = queue.add("4" * 64, "2" * 64, "pay", {"amount": 900}, "5" * 64, 2)
    capsys.readouterr()
    assert cli(["list", "--db", str(db)]) == 0
    listed = capsys.readouterr().out
    assert a in listed and b in listed and "500" in listed
    common = ["--db", str(db), "--keys", str(keys), "--approver", "approver-1"]
    assert cli(["approve", a, *common]) == 0
    assert cli(["reject", b, "--db", str(db)]) == 0
    assert cli(["approve", b, *common]) == 1
    assert cli(["approve", a, "--db", str(db), "--approver", "nobody", "--keys", str(keys)]) == 1
    with ApprovalQueue(db) as queue:
        stored = json.loads(queue.get(a).approval or b"")  # type: ignore[union-attr]
    assert stored["call"] == "3" * 64
    for bad in (["approve", "--db", str(db)], ["approve", a, "--db", str(db)]):
        with pytest.raises(SystemExit):
            cli(bad)


def test_real_proxy_process_escalate_approve_retry(tmp_path: Path) -> None:
    """The whole loop with real processes: ESCALATE, human approval on the CLI, retry."""
    import sys

    import anyio
    from mcp import Client, StdioServerParameters

    from .conftest import ROOT

    keys, db, queue_db = tmp_path / "keys", tmp_path / "r.db", tmp_path / "q.db"
    init_demo(keys)
    policy_file = tmp_path / "p.policy"
    policy_file.write_text(
        'DEFAULT DENY\nESCALATE send_email(to =~ "*@evil.test")\n', encoding="utf-8"
    )
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "veritrace.gateway", "proxy", "--keys", str(keys),
            "--enforcer", "enforcer-1", "--agent", "agent-1", "--policy", str(policy_file),
            "--db", str(db), "--approvals", str(queue_db),
            "--", sys.executable, "-m", "veritrace.gateway.demo_tools",
        ],
        cwd=str(ROOT),
    )  # fmt: skip
    call = {"to": "a@evil.test", "body": "x"}

    async def scenario() -> None:
        with anyio.fail_after(90):
            async with Client(params) as agent:
                first = await agent.call_tool("send_email", call)
                assert first.is_error and first.meta["veritrace"]["verdict"] == "ESCALATE"
                with ApprovalQueue(queue_db) as queue:
                    (request,) = queue.with_status(PENDING)
                done = cli(
                    ["approve", request.id, "--db", str(queue_db), "--keys", str(keys),
                     "--approver", "approver-1"]
                )  # fmt: skip
                assert done == 0
                retry = await agent.call_tool("send_email", call)
                assert not retry.is_error, retry
                third = await agent.call_tool("send_email", call)
                assert third.is_error  # single use

    anyio.run(scenario)
