"""Argument mapping and the fail-closed interceptor core (Phase 3)."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from veritrace.auditor import Verifier
from veritrace.gateway.arguments import MAX_ARGS, ArgumentError, normalize_arguments
from veritrace.gateway.interceptor import Interceptor, Outcome, ToolBlocked
from veritrace.policy import Policy, Verdict, load_policy, load_policy_file
from veritrace.record import RecordStore
from veritrace.record.recorder import Recorder

from .conftest import ROOT, World, make_clock

DEMO_POLICY = ROOT / "eval" / "demo" / "assistant.policy"


# ------------------------------------------------------------------------------ arguments
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"a": "x", "b": 3}, {"a": "x", "b": 3}),
        ({"flag": True, "off": False}, {"flag": "true", "off": "false"}),
        ({"n": None}, {"n": "null"}),
        ({"big": 2**53}, {"big": str(2**53)}),
        ({"edge": 2**53 - 1}, {"edge": 2**53 - 1}),
        ({"f": 0.5}, {"f": "0.5"}),
        ({"f": 1e30}, {"f": "1e+30"}),
        ({"l": [1, "a"]}, {"l": '[1,"a"]'}),
        ({"t": (1, 2)}, {"t": "[1,2]"}),
        ({"d": {"b": 1, "a": 2}}, {"d": '{"a":2,"b":1}'}),
        (None, {}),
        ({}, {}),
    ],
)
def test_argument_mapping(raw: object, expected: dict[str, object]) -> None:
    assert normalize_arguments(raw) == expected  # type: ignore[arg-type]


def test_large_structures_become_a_digest() -> None:
    out = normalize_arguments({"blob": ["x" * 50] * 100})
    value = out["blob"]
    assert isinstance(value, str) and value.startswith("sha256:") and len(value) == 7 + 64
    assert out == normalize_arguments({"blob": ["x" * 50] * 100})  # deterministic


@pytest.mark.parametrize(
    "raw",
    [
        {"x": math.nan},
        {"x": math.inf},
        {"x": object()},
        {"x": b"bytes"},
        {"": "empty name"},
        {1: "int name"},
        "not a mapping",
        {f"k{i}": i for i in range(MAX_ARGS + 1)},
    ],
)
def test_unrepresentable_arguments_are_refused(raw: object) -> None:
    with pytest.raises(ArgumentError):
        normalize_arguments(raw)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- interceptor
class Rig:
    """An interceptor over a fresh store, plus the pieces tests need to attack it."""

    def __init__(self, world: World, policy: Policy, path: Path) -> None:
        self.world, self.policy, self.path = world, policy, path
        self.store = RecordStore(path)
        self.recorder = Recorder(self.store, policy, world.enforcer, clock=make_clock())
        self.interceptor = Interceptor(self.recorder, world.agent.cert_id)

    def verify(self) -> None:
        report = Verifier(self.policy, self.world.trust).verify_all(self.store)
        assert report.ok, report.findings


@pytest.fixture
def rig(tmp_path: Path, world: World):  # type: ignore[no-untyped-def]
    r = Rig(world, load_policy_file(DEMO_POLICY), tmp_path / "gw.db")
    yield r
    r.store.close()


def test_allow_deny_and_default_deny_each_produce_a_record(rig: Rig) -> None:
    allow = rig.interceptor.decide("read_file", {"path": "workspace/a.txt"})
    deny = rig.interceptor.decide("delete_everything", {"path": "/"})  # no rule: default DENY
    assert allow.allowed and allow.verdict is Verdict.ALLOW and allow.seq == 0
    assert not deny.allowed and deny.verdict is Verdict.DENY and deny.seq == 1
    assert allow.record_hash and deny.record_hash and allow.record_hash != deny.record_hash
    assert rig.store.count() == 2
    rig.verify()


def test_temporal_rule_blocks_exfiltration_after_a_customer_read(rig: Rig) -> None:
    ic = rig.interceptor
    assert ic.decide("send_email", {"to": "x@evil.test", "body": "hi"}).allowed  # before: fine
    assert ic.decide("read_file", {"path": "customers/list.csv"}).allowed
    blocked = ic.decide("send_email", {"to": "x@evil.test", "body": "data"})
    assert not blocked.allowed and blocked.verdict is Verdict.DENY
    assert "no_exfiltration" in blocked.rules and "no_exfiltration" in blocked.message()
    assert ic.decide("send_email", {"to": "bob@corp.example", "body": "ok"}).allowed  # internal
    rig.verify()


def test_escalate_blocks_for_now(tmp_path: Path, world: World) -> None:
    policy = load_policy("DEFAULT DENY\nESCALATE pay(amount > 100)\nALLOW pay(amount <= 100)")
    with RecordStore(tmp_path / "e.db") as store:
        ic = Interceptor(Recorder(store, policy, world.enforcer), world.agent.cert_id)
        out = ic.decide("pay", {"amount": 500})
    assert not out.allowed and out.verdict is Verdict.ESCALATE and out.seq == 0
    assert "approval required" in out.message()


def test_message_for_the_agent_never_contains_internal_error_text(rig: Rig) -> None:
    rig.recorder._monitor.step = lambda *_a, **_k: (_ for _ in ()).throw(  # type: ignore[method-assign]
        RuntimeError("SECRET /internal/path")
    )
    out = rig.interceptor.decide("read_file", {"path": "workspace/a"})
    assert "SECRET" not in out.message() and "SECRET" in (out.error or "")


# ------------------------------------------- fail closed (Phase 3 acceptance: forced crash)
def _boom(*_args: object, **_kwargs: object) -> None:
    raise RuntimeError("injected failure")


def test_forced_monitor_crash_blocks_the_call_and_records_nothing(rig: Rig) -> None:
    assert rig.interceptor.decide("read_file", {"path": "workspace/a"}).allowed
    rig.recorder._monitor.step = _boom  # type: ignore[method-assign]
    out = rig.interceptor.decide("read_file", {"path": "workspace/b"})
    assert not out.allowed and out.verdict is None and out.seq is None
    assert out.error and "injected failure" in out.error
    assert rig.store.count() == 1 and rig.interceptor.failures == 1


def test_forced_signer_crash_blocks_the_call(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    import veritrace.record.recorder as recorder_module

    monkeypatch.setattr(recorder_module, "sign_record", _boom)
    out = rig.interceptor.decide("read_file", {"path": "workspace/a"})
    assert not out.allowed and out.verdict is None and rig.store.count() == 0


def test_forced_store_failure_blocks_the_call(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rig.store, "append", _boom)
    out = rig.interceptor.decide("read_file", {"path": "workspace/a"})
    assert not out.allowed and out.verdict is None and rig.store.count() == 0


def test_a_real_closed_database_blocks_the_call(rig: Rig) -> None:
    rig.store.close()
    out = rig.interceptor.decide("read_file", {"path": "workspace/a"})
    assert not out.allowed and out.verdict is None


def test_recovers_after_a_failure_with_a_valid_unbroken_chain(rig: Rig) -> None:
    ic = rig.interceptor
    ic.decide("read_file", {"path": "customers/a"})
    good_step = rig.recorder._monitor.step
    rig.recorder._monitor.step = _boom  # type: ignore[method-assign]
    assert not ic.decide("read_file", {"path": "workspace/x"}).allowed
    rig.recorder._monitor.step = good_step  # type: ignore[method-assign]
    # State was untouched by the failure: the temporal rule still remembers the customer read.
    assert not ic.decide("send_email", {"to": "x@evil.test", "body": "d"}).allowed
    assert [r.seq for r in rig.store.iter_rows()] == [0, 1]
    rig.verify()


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("approval", {"action": "send_email"}),  # reserved name: an agent cannot forge approvals
        ("", {}),
        ("read_file", {"path": math.nan}),
        ("read_file", {"path": object()}),
    ],
)
def test_malformed_calls_are_blocked_without_a_record(rig: Rig, tool: str, args: dict) -> None:  # type: ignore[type-arg]
    out = rig.interceptor.decide(tool, args)
    assert not out.allowed and out.verdict is None and rig.store.count() == 0


def test_agent_cannot_unlock_a_rule_by_calling_a_tool_named_approval(rig: Rig) -> None:
    ic = rig.interceptor
    ic.decide("read_file", {"path": "customers/a"})
    ic.decide("approval", {"action": "send_email"})  # refused, so it must not count
    assert not ic.decide("send_email", {"to": "x@evil.test", "body": "d"}).allowed


def test_unexpected_exception_types_are_still_failures(rig: Rig) -> None:
    def raise_keyboardless(*_a: object, **_k: object) -> None:
        raise ZeroDivisionError("odd")

    rig.recorder.record = raise_keyboardless  # type: ignore[method-assign]
    assert not rig.interceptor.decide("read_file", {"path": "workspace/a"}).allowed


def test_invalid_agent_id_is_rejected_up_front(rig: Rig) -> None:
    for bad in ("", "not-hex", "AB" * 32, "ab" * 31):
        with pytest.raises(ValueError):
            Interceptor(rig.recorder, bad)


# ------------------------------------------------------------------------------- call()
def test_call_runs_forward_only_when_allowed(rig: Rig) -> None:
    ran: list[str] = []
    outcome, value = rig.interceptor.call(
        "read_file", {"path": "workspace/a"}, lambda: ran.append("x") or "result"
    )
    assert outcome.allowed and value == "result" and ran == ["x"]
    with pytest.raises(ToolBlocked) as blocked:
        rig.interceptor.call("rm_rf", {}, lambda: ran.append("BAD"))
    assert ran == ["x"] and blocked.value.outcome.verdict is Verdict.DENY
    assert "DENY" in str(blocked.value)


def test_outcome_messages() -> None:
    assert Outcome(True, Verdict.ALLOW, "ok").message() == "allowed"
    assert "unavailable" in Outcome(False, None, "enforcement error").message()
