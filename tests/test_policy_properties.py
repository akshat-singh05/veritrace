"""Property tests: the incremental monitor must equal a naive, from-the-definition evaluator.

The reference evaluator below re-reads the *whole trace* at every step and applies the textbook
definition of each past-time operator with explicit loops. It shares no incremental state with
``Monitor``, so agreement on thousands of random (policy, trace) pairs is strong evidence that
the finite/cofinite-set state is exact (element 1), and that decisions are reproducible from
stored state (element 5).
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from veritrace.policy import Decision, Event, Monitor, Verdict, load_policy
from veritrace.policy.monitor import _compare_count, _same, eval_op, match_pattern
from veritrace.policy.nodes import (
    And,
    Atom,
    Cmp,
    Count,
    FalseF,
    Formula,
    Hist,
    Lit,
    Not,
    Once,
    Operand,
    Or,
    Prev,
    SetLit,
    Since,
    TrueF,
    Var,
)
from veritrace.policy.verdict import strongest

SETTINGS = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

# ------------------------------------------------------------------ reference evaluator


def _val(o: Operand, env: Mapping[str, object]) -> object:
    if isinstance(o, Var):
        return env[o.name]
    if isinstance(o, Lit):
        return o.value
    assert isinstance(o, SetLit)
    return o.values


def holds(node: Formula, trace: list[Event], i: int, env: Mapping[str, object]) -> bool:
    """Does ``node`` hold at position ``i`` of ``trace`` under variable assignment ``env``?"""
    if isinstance(node, TrueF):
        return True
    if isinstance(node, FalseF):
        return False
    if isinstance(node, Atom):
        binds = match_pattern(node.pattern, trace[i])
        return binds is not None and all(_same(env[k], v) for k, v in binds.items())  # type: ignore[arg-type]
    if isinstance(node, Cmp):
        return eval_op(node.op, _val(node.left, env), _val(node.right, env))  # type: ignore[arg-type]
    if isinstance(node, Not):
        return not holds(node.item, trace, i, env)
    if isinstance(node, And):
        return all(holds(x, trace, i, env) for x in node.items)
    if isinstance(node, Or):
        return any(holds(x, trace, i, env) for x in node.items)
    if isinstance(node, Once):
        return any(holds(node.item, trace, j, env) for j in range(i + 1))
    if isinstance(node, Hist):
        return all(holds(node.item, trace, j, env) for j in range(i + 1))
    if isinstance(node, Prev):
        return i > 0 and holds(node.item, trace, i - 1, env)
    if isinstance(node, Since):
        return any(
            holds(node.right, trace, j, env)
            and all(holds(node.left, trace, k, env) for k in range(j + 1, i + 1))
            for j in range(i + 1)
        )
    assert isinstance(node, Count)
    total = sum(1 for j in range(i + 1) if holds(node.item, trace, j, env))
    return _compare_count(total, node.op, node.n)


def reference_decisions(monitor: Monitor, trace: list[Event]) -> list[Decision]:
    out: list[Decision] = []
    for i, event in enumerate(trace):
        if event.kind == "approval":
            out.append(Decision(Verdict.ALLOW, (), "approval_event"))
            continue
        fired: list[str] = []
        verdicts: set[Verdict] = set()
        for rule in monitor.policy.rules:
            binds = match_pattern(rule.trigger, event)
            if binds is not None and holds(rule.cond, trace, i, binds):
                fired.append(rule.id)
                verdicts.add(rule.verdict)
        winner = strongest(verdicts)
        if winner is None:
            out.append(Decision(monitor.policy.default, (), "default"))
        else:
            out.append(Decision(winner, tuple(fired), "rule"))
    return out


# ------------------------------------------------------------------------- generators
TOOLS = ["a", "b", "c"]

with_var = st.one_of(
    st.sampled_from(TOOLS).map(lambda t: f"{t}()"),
    st.sampled_from(TOOLS).map(lambda t: f"{t}(x=$v)"),
    st.sampled_from(TOOLS).map(lambda t: f"{t}(x=$v, n>=1)"),
    st.sampled_from(TOOLS).map(lambda t: f"{t}(n>1)"),
    st.just("approval(x=$v)"),
    st.just("*(x=$v)"),
)
no_var = st.one_of(
    st.sampled_from(TOOLS).map(lambda t: f"{t}()"),
    st.sampled_from(TOOLS).map(lambda t: f'{t}(x IN ["p", "q"])'),
    st.sampled_from(TOOLS).map(lambda t: f"{t}(n<2)"),
    st.just("approval()"),
    st.just("*()"),
)


def temporal_body(atoms: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.recursive(
        atoms,
        lambda c: st.one_of(
            c.map(lambda f: f"NOT ({f})"),
            st.tuples(c, c).map(lambda t: f"({t[0]}) AND ({t[1]})"),
            st.tuples(c, c).map(lambda t: f"({t[0]}) OR ({t[1]})"),
            c.map(lambda f: f"ONCE({f})"),
            c.map(lambda f: f"HISTORICALLY({f})"),
            c.map(lambda f: f"PREV({f})"),
            st.tuples(c, c).map(lambda t: f"({t[0]}) SINCE ({t[1]})"),
        ),
        max_leaves=5,
    )


def root_of(body: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.one_of(
        body.map(lambda f: f"ONCE({f})"),
        body.map(lambda f: f"HISTORICALLY({f})"),
        body.map(lambda f: f"PREV({f})"),
        st.tuples(body, body).map(lambda t: f"({t[0]}) SINCE ({t[1]})"),
    )


def combine(leaves: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    return st.recursive(
        leaves,
        lambda c: st.one_of(
            c.map(lambda f: f"NOT ({f})"),
            st.tuples(c, c).map(lambda t: f"({t[0]}) AND ({t[1]})"),
            st.tuples(c, c).map(lambda t: f"({t[0]}) OR ({t[1]})"),
        ),
        max_leaves=3,
    )


counts = temporal_body(no_var).flatmap(
    lambda f: st.tuples(st.sampled_from(["=", "!=", "<", "<=", ">", ">="]), st.integers(0, 3)).map(
        lambda t, f=f: f"COUNT({f}) {t[0]} {t[1]}"
    )
)
value_preds = st.sampled_from(['$v = "p"', '$v != "q"', '$v =~ "p*"', '$v IN ["q", "r"]'])

var_conditions = combine(st.one_of(root_of(temporal_body(with_var)), counts, value_preds))
plain_conditions = combine(st.one_of(root_of(temporal_body(no_var)), counts))


@st.composite
def policies(draw: st.DrawFn) -> str:
    return "\n".join(
        [
            f"DEFAULT {draw(st.sampled_from(['DENY', 'ALLOW', 'ESCALATE']))}",
            "LIMIT 1000",
            f"DENY b(x=$v) IF {draw(var_conditions)}",
            f"ESCALATE c() IF {draw(plain_conditions)}",
            f"ALLOW a() IF {draw(plain_conditions)}",
            f"DENY *(x=$v) IF {draw(var_conditions)}",
        ]
    )


events = st.one_of(
    st.builds(
        lambda t, x, n: Event.tool_call(t, {"x": x, "n": n}),
        st.sampled_from(TOOLS),
        st.sampled_from(["p", "q", "r"]),
        st.integers(0, 3),
    ),
    st.builds(lambda t, n: Event.tool_call(t, {"n": n}), st.sampled_from(TOOLS), st.integers(0, 3)),
    st.builds(lambda x: Event.approval({"x": x}), st.sampled_from(["p", "q", "r"])),
)
traces = st.lists(events, max_size=10)


# ------------------------------------------------------------------------------ tests
@SETTINGS
@given(policies(), traces)
def test_monitor_equals_reference_semantics(policy_text: str, trace: list[Event]) -> None:
    monitor = Monitor(load_policy(policy_text))
    state = monitor.initial_state()
    actual: list[Decision] = []
    for event in trace:
        result = monitor.step(state, event)
        actual.append(result.decision)
        state = result.state
    assert actual == reference_decisions(monitor, trace), policy_text


@SETTINGS
@given(policies(), traces)
def test_determinism_roundtrip_and_bounded_state(policy_text: str, trace: list[Event]) -> None:
    policy = load_policy(policy_text)
    monitor = Monitor(policy)
    first = monitor.initial_state()
    second = monitor.initial_state()
    for event in trace:
        r1 = monitor.step(first, event)
        r2 = Monitor(load_policy(policy_text)).step(second, event)  # independent instance
        assert r1.decision == r2.decision
        assert r1.state == r2.state and r1.state.digest() == r2.state.digest()
        first, second = r1.state, r2.state
        data = json.loads(first.serialize())
        assert monitor.state_from_canonical(data) == first  # serialize/deserialize round trip
        assert len(first.serialize()) <= policy.max_state_bytes()


@SETTINGS
@given(policies(), traces)
def test_step_depends_only_on_state_and_event_not_on_history(
    policy_text: str, trace: list[Event]
) -> None:
    """Re-running one step from the *deserialized* previous state gives the same result.

    This is the property the independent auditor relies on for O(1) verification.
    """
    monitor = Monitor(load_policy(policy_text))
    state = monitor.initial_state()
    for event in trace:
        restored = monitor.state_from_canonical(json.loads(state.serialize()))
        assert monitor.step(restored, event) == monitor.step(state, event)
        state = monitor.step(state, event).state
