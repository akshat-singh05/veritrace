"""Monitor semantics: each operator, verdict logic, bounds, state serialization."""

from __future__ import annotations

import json
from typing import Any

import pytest

from veritrace.policy import Event, EventError, Monitor, StateError, load_policy
from veritrace.policy.monitor import (
    REASON_APPROVAL,
    REASON_DEFAULT,
    REASON_RULE,
    REASON_STATE_BOUND,
    eval_op,
    match_pattern,
)

from .helpers import ev, run, verdicts

# ------------------------------------------------------------------------ operators


def test_once_is_inclusive_of_the_current_step() -> None:
    pol = "DEFAULT ALLOW\nDENY b() IF ONCE(a())"
    assert verdicts(pol, [ev("b")]) == ["ALLOW"]
    assert verdicts(pol, [ev("a"), ev("b")]) == ["ALLOW", "DENY"]
    assert verdicts(pol, [ev("a"), ev("c"), ev("c"), ev("b")])[-1] == "DENY"
    # inclusive: the current event itself counts
    assert verdicts("DEFAULT ALLOW\nDENY a() IF ONCE(a())", [ev("a")]) == ["DENY"]


def test_prev_looks_exactly_one_step_back() -> None:
    pol = "DEFAULT ALLOW\nDENY b() IF PREV(a())"
    assert verdicts(pol, [ev("b")]) == ["ALLOW"]  # false at the first step
    assert verdicts(pol, [ev("a"), ev("b")]) == ["ALLOW", "DENY"]
    assert verdicts(pol, [ev("a"), ev("c"), ev("b")])[-1] == "ALLOW"


def test_historically_is_vacuously_true_then_breaks_forever() -> None:
    pol = "DEFAULT ALLOW\nDENY b() IF HISTORICALLY(NOT c())"
    assert verdicts(pol, [ev("b")]) == ["DENY"]
    assert verdicts(pol, [ev("a"), ev("b")])[-1] == "DENY"
    assert verdicts(pol, [ev("c"), ev("b")])[-1] == "ALLOW"
    assert verdicts(pol, [ev("c"), ev("a"), ev("a"), ev("b")])[-1] == "ALLOW"  # never recovers


def test_since_requires_trigger_then_unbroken_condition() -> None:
    pol = "DEFAULT ALLOW\nDENY b() IF (NOT d()) SINCE a()"
    assert verdicts(pol, [ev("b")]) == ["ALLOW"]  # no a() yet
    assert verdicts(pol, [ev("a"), ev("b")])[-1] == "DENY"
    assert verdicts(pol, [ev("a"), ev("d"), ev("b")])[-1] == "ALLOW"  # chain broken by d()
    assert verdicts(pol, [ev("a"), ev("d"), ev("a"), ev("b")])[-1] == "DENY"  # restarted


def test_count_includes_current_step_and_saturates() -> None:
    pol = "DEFAULT ALLOW\nDENY b() IF COUNT(a()) >= 2"
    assert verdicts(pol, [ev("a"), ev("b")])[-1] == "ALLOW"
    assert verdicts(pol, [ev("a"), ev("a"), ev("b")])[-1] == "DENY"
    # counter never exceeds n + 1, however long the trace
    _, state, _ = run(pol, [ev("a")] * 50)
    assert state.slots == (3,)


@pytest.mark.parametrize(
    ("op", "n", "events_a", "expected"),
    [
        ("=", 2, 2, "DENY"),
        ("=", 2, 3, "ALLOW"),
        ("!=", 2, 3, "DENY"),
        ("<", 2, 1, "DENY"),
        ("<=", 2, 2, "DENY"),
        (">", 2, 3, "DENY"),
        (">", 2, 2, "ALLOW"),
    ],
)
def test_count_comparators(op: str, n: int, events_a: int, expected: str) -> None:
    pol = f"DEFAULT ALLOW\nDENY b() IF COUNT(a()) {op} {n}"
    assert verdicts(pol, [ev("a")] * events_a + [ev("b")])[-1] == expected


def test_nested_temporal_operators() -> None:
    pol = "DEFAULT ALLOW\nDENY c() IF ONCE(a() AND PREV(b()))"
    assert verdicts(pol, [ev("b"), ev("a"), ev("c")])[-1] == "DENY"
    assert verdicts(pol, [ev("a"), ev("b"), ev("c")])[-1] == "ALLOW"


def test_every_nested_operator_advances_even_when_logic_short_circuits() -> None:
    # The inner ONCE(b()) must keep tracking b() although AND's left side is false.
    pol = "DEFAULT ALLOW\nDENY z() IF ONCE(FALSE AND ONCE(b())) OR ONCE(ONCE(b()))"
    assert verdicts(pol, [ev("b"), ev("z")])[-1] == "DENY"


# ----------------------------------------------------------------------- parameters


def test_parametric_once_tracks_values_separately() -> None:
    pol = "DEFAULT ALLOW\nDENY b(x=$v) IF NOT ONCE(a(x=$v))"
    assert verdicts(pol, [ev("b", x="p")]) == ["DENY"]
    assert verdicts(pol, [ev("a", x="p"), ev("b", x="p")])[-1] == "ALLOW"
    assert verdicts(pol, [ev("a", x="p"), ev("b", x="q")])[-1] == "DENY"
    assert verdicts(pol, [ev("a", x="p"), ev("a", x="q"), ev("b", x="q")])[-1] == "ALLOW"


def test_parametric_state_can_be_cofinite_and_is_still_exact() -> None:
    pol = "DEFAULT ALLOW\nDENY b(x=$v) IF HISTORICALLY(NOT a(x=$v))"
    decisions, state, _ = run(pol, [ev("a", x="p"), ev("b", x="p"), ev("b", x="q")])
    assert [d.verdict.value for d in decisions] == ["ALLOW", "ALLOW", "DENY"]
    assert state.canonical()["nodes"] == [{"cof": True, "vals": ["p"]}]


def test_variable_repeated_on_two_keys_must_agree() -> None:
    pol = "DEFAULT ALLOW\nDENY b(x=$v) IF ONCE(a(p=$v, q=$v))"
    assert verdicts(pol, [ev("a", p="u", q="u"), ev("b", x="u")])[-1] == "DENY"
    assert verdicts(pol, [ev("a", p="u", q="w"), ev("b", x="u")])[-1] == "ALLOW"


def test_value_predicates_and_macros_at_top_level() -> None:
    pol = (
        "DEFAULT ALLOW\nDEFINE big($a) = $a > 1000\n"
        'DENY pay(amount=$m, to=$t) IF big($m) AND NOT $t IN ["bank"]'
    )
    assert verdicts(pol, [ev("pay", amount=5000, to="shop")]) == ["DENY"]
    assert verdicts(pol, [ev("pay", amount=5000, to="bank")]) == ["ALLOW"]
    assert verdicts(pol, [ev("pay", amount=10, to="shop")]) == ["ALLOW"]


def test_macros_may_combine_comparisons_and_expand_to_the_same_policy() -> None:
    macro = (
        "DEFINE midrange($a) = ($a > 10 AND $a < 100) OR (NOT $a != 500 AND TRUE)\n"
        "DEFAULT ALLOW\nDENY pay(amount=$m) IF midrange($m)"
    )
    assert verdicts(macro, [ev("pay", amount=50), ev("pay", amount=500)]) == ["DENY", "DENY"]
    assert verdicts(macro, [ev("pay", amount=5), ev("pay", amount=100)]) == ["ALLOW", "ALLOW"]
    inline = (
        "DEFAULT ALLOW\nDENY pay(amount=$m) IF ($m > 10 AND $m < 100) OR (NOT $m != 500 AND TRUE)"
    )
    assert load_policy(macro).policy_hash == load_policy(inline).policy_hash


# ---------------------------------------------------------------------- verdict logic


def test_precedence_deny_over_escalate_over_allow() -> None:
    allow = "ALLOW t()\n"
    esc = "ESCALATE t()\n"
    deny = "DENY t()\n"
    assert verdicts(allow + esc + deny, [ev("t")]) == ["DENY"]
    assert verdicts(allow + esc, [ev("t")]) == ["ESCALATE"]
    assert verdicts(allow, [ev("t")]) == ["ALLOW"]
    assert verdicts(esc + deny, [ev("t")]) == ["DENY"]


def test_matched_rules_and_reason() -> None:
    decisions, _, _ = run("RULE r1: ALLOW t()\nRULE r2: ESCALATE t()", [ev("t"), ev("u")])
    assert decisions[0].matched_rules == ("r1", "r2") and decisions[0].reason == REASON_RULE
    assert decisions[1].matched_rules == () and decisions[1].reason == REASON_DEFAULT


@pytest.mark.parametrize("default", ["DENY", "ESCALATE", "ALLOW"])
def test_default_verdict_is_configurable_and_deny_by_default(default: str) -> None:
    assert verdicts(f"DEFAULT {default}\nALLOW known()", [ev("unknown")]) == [default]
    assert verdicts("ALLOW known()", [ev("unknown")]) == ["DENY"]  # no DEFAULT given


def test_wildcard_trigger_matches_tool_calls_but_not_approvals() -> None:
    pol = "DEFAULT ALLOW\nDENY *(danger=1)"
    decisions, _, _ = run(pol, [ev("anything", danger=1), ev("approval", danger=1)])
    assert [d.verdict.value for d in decisions] == ["DENY", "ALLOW"]
    assert decisions[1].reason == REASON_APPROVAL


def test_approval_events_advance_state_and_are_not_refused_by_rules() -> None:
    pol = 'DEFAULT DENY\nALLOW send()\nDENY send() IF NOT ONCE(approval(action="send"))'
    assert verdicts(pol, [ev("send")]) == ["DENY"]
    assert verdicts(pol, [ev("approval", action="send"), ev("send")]) == ["ALLOW", "ALLOW"]
    # approval for a different action does not unlock it
    assert verdicts(pol, [ev("approval", action="other"), ev("send")])[-1] == "DENY"


def test_agent_cannot_forge_an_approval_with_a_tool_call() -> None:
    with pytest.raises(EventError):
        Event.tool_call("approval", {"action": "send"})


def test_denied_calls_still_advance_state_attempt_semantics() -> None:
    pol = "DEFAULT DENY\nDENY a()\nDENY b() IF ONCE(a())\nALLOW b()"
    assert verdicts(pol, [ev("a"), ev("b")]) == ["DENY", "DENY"]


# ------------------------------------------------------------- matching and operators


def test_missing_argument_never_matches_any_constraint() -> None:
    pol = load_policy('DENY t(x != "a")\nDENY t(x NOT IN ["a"])\nDENY t(x !~ "a*")')
    for rule in pol.rules:
        assert match_pattern(rule.trigger, ev("t")) is None
    assert match_pattern(pol.rules[0].trigger, ev("t", x="b")) == {}


def test_comparisons_are_type_strict() -> None:
    assert eval_op("=", 1, 1) and not eval_op("=", 1, "1")
    assert eval_op("!=", 1, "1")
    assert not eval_op("<", "a", 5) and not eval_op(">", 5, "a")
    assert not eval_op("=~", 5, "5*") and not eval_op("!~", 5, "x")
    assert eval_op("IN", 1, (1, "a")) and not eval_op("IN", "1", (1, 2))
    assert eval_op("NOT IN", "z", ("a",))
    assert not eval_op("IN", 1, 1)  # type: ignore[arg-type]
    assert not eval_op("=", 1, (1,))
    assert not eval_op("bogus", 1, 1)


def test_glob_is_case_sensitive_and_star_crosses_slashes() -> None:
    assert eval_op("=~", "customers/a/b.csv", "customers/*")
    assert not eval_op("=~", "Customers/a", "customers/*")
    assert eval_op("=~", "a.csv", "*.csv") and not eval_op("=~", "a.txt", "*.csv")


# --------------------------------------------------------------------------- bounds


def test_set_bound_fails_closed_and_leaves_state_unchanged() -> None:
    pol = load_policy("LIMIT 2\nDEFAULT ALLOW\nDENY b(x=$v) IF NOT ONCE(a(x=$v))")
    mon = Monitor(pol)
    state = mon.initial_state()
    for value in ("p", "q"):
        state = mon.step(state, ev("a", x=value)).state
    before = state.digest()
    result = mon.step(state, ev("a", x="r"))  # a third distinct value exceeds LIMIT 2
    assert result.decision.verdict.value == "DENY"
    assert result.decision.reason == REASON_STATE_BOUND
    assert result.state.digest() == before  # event was not absorbed
    # events that do not add a new value still work, and old values stay known
    assert mon.step(state, ev("a", x="p")).decision.reason != REASON_STATE_BOUND
    assert mon.step(state, ev("b", x="q")).decision.verdict.value == "ALLOW"


def test_overlong_bound_value_fails_closed() -> None:
    pol = "DEFAULT ALLOW\nDENY b(x=$v) IF NOT ONCE(a(x=$v))"
    decisions, _, _ = run(pol, [ev("a", x="y" * 300)])
    assert decisions[0].reason == REASON_STATE_BOUND and decisions[0].verdict.value == "DENY"
    ok, _, _ = run(pol, [ev("a", x="y" * 256)])
    assert ok[0].reason == REASON_DEFAULT


def test_long_non_bound_arguments_are_fine() -> None:
    pol = "DEFAULT ALLOW\nDENY send(to=$v) IF NOT ONCE(a(x=$v))"
    decisions, _, _ = run(pol, [ev("send", to="p", body="z" * 100_000)])
    assert decisions[0].reason == REASON_RULE


def test_state_never_exceeds_documented_bound_over_long_traces() -> None:
    pol = load_policy(
        "LIMIT 8\nDEFAULT ALLOW\nDENY b(x=$v) IF NOT ONCE(a(x=$v)) AND COUNT(c()) > 3"
    )
    mon = Monitor(pol)
    state = mon.initial_state()
    for i in range(500):
        state = mon.step(state, ev("a", x=f"value-{i}")).state
        state = mon.step(state, ev("c")).state
        assert len(state.serialize()) <= pol.max_state_bytes()
    assert len(state.serialize()) < 1000  # and in practice it is tiny


# --------------------------------------------------------------- state serialization


def _roundtrip_policy() -> str:
    return (
        "LIMIT 16\nDEFAULT ALLOW\n"
        "DENY b(x=$v) IF NOT ONCE(a(x=$v)) AND HISTORICALLY(NOT c(x=$v)) AND COUNT(d()) > 2"
    )


def test_state_roundtrip_and_digest_stability() -> None:
    events = [ev("a", x="p"), ev("c", x=5), ev("d"), ev("d"), ev("a", x="q")]
    _, state, mon = run(_roundtrip_policy(), events)
    restored = mon.state_from_canonical(json.loads(state.serialize()))
    assert restored == state and restored.digest() == state.digest()


def test_identical_traces_give_identical_digests() -> None:
    events = [ev("a", x="p"), ev("c", x=5), ev("d")]
    _, s1, _ = run(_roundtrip_policy(), events)
    _, s2, _ = run(_roundtrip_policy(), events)
    assert s1.digest() == s2.digest() and s1.serialize() == s2.serialize()


def test_state_digest_depends_on_history_not_just_verdicts() -> None:
    _, s1, _ = run(_roundtrip_policy(), [ev("a", x="p")])
    _, s2, _ = run(_roundtrip_policy(), [ev("a", x="q")])
    assert s1.digest() != s2.digest()


def test_initial_state_is_canonical_and_empty_policy_has_empty_state() -> None:
    _, state, mon = run(_roundtrip_policy(), [])
    assert state == mon.initial_state()
    assert state.canonical()["nodes"][1] == {"cof": True, "vals": []}  # HISTORICALLY starts true
    _, empty, _ = run("DENY t()", [ev("t")])
    assert empty.serialize() == b'{"nodes":[],"v":1}'


def _good() -> dict[str, Any]:
    _, state, _ = run(_roundtrip_policy(), [ev("a", x="p"), ev("a", x="q")])
    return state.canonical()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(v=2),
        lambda d: d.update(extra=1),
        lambda d: d.update(nodes=d["nodes"][:-1]),
        lambda d: d.update(nodes="x"),
        lambda d: d["nodes"][0].update(vals=["q", "p"]),  # not sorted: non-canonical
        lambda d: d["nodes"][0].update(vals=["p", "p", "q"]),  # duplicate
        lambda d: d["nodes"][0].update(vals=[str(i) for i in range(17)]),  # over LIMIT 16
        lambda d: d["nodes"][0].update(vals=[True]),
        lambda d: d["nodes"][0].update(vals=[1.5]),
        lambda d: d["nodes"][0].update(cof="yes"),
        lambda d: d["nodes"][0].update(extra=1),
        lambda d: d["nodes"][2].update(n=-1),
        lambda d: d["nodes"][2].update(n=True),
        lambda d: d["nodes"][2].update(n="3"),
        lambda d: d["nodes"].__setitem__(2, {"cof": False, "vals": []}),  # wrong slot type
        lambda d: d["nodes"].__setitem__(0, 5),
    ],
)
def test_tampered_or_malformed_state_is_rejected(mutate: Any) -> None:
    data = _good()
    mutate(data)
    mon = run(_roundtrip_policy(), [])[2]
    with pytest.raises(StateError):
        mon.state_from_canonical(data)
