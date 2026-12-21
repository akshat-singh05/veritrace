"""Events (canonical form, validation) and the finite/cofinite set algebra."""

from __future__ import annotations

import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

from veritrace.policy import Event, EventError
from veritrace.policy.events import MAX_INT, scalar_sort_key
from veritrace.policy.rel import ALL, NONE, Rel, single

# ------------------------------------------------------------------------------- events


def test_event_digest_is_independent_of_argument_order() -> None:
    a = Event.tool_call("send_email", {"to": "a@x", "subject": "hi"})
    b = Event.tool_call("send_email", {"subject": "hi", "to": "a@x"})
    assert a == b
    assert a.digest() == b.digest()


def test_event_digest_changes_with_any_field() -> None:
    base = Event.tool_call("t", {"a": 1})
    assert base.digest() != Event.tool_call("t", {"a": 2}).digest()
    assert base.digest() != Event.tool_call("u", {"a": 1}).digest()
    assert base.digest() != Event.tool_call("t", {"a": "1"}).digest()  # int vs str differ
    assert base.digest() != Event.approval({"a": 1}).digest()


def test_event_canonical_known_value() -> None:
    # Pins the canonical form so an accidental change to hashing is caught.
    e = Event.tool_call("read_file", {"path": "a"})
    assert e.canonical() == {"kind": "tool_call", "tool": "read_file", "args": {"path": "a"}}
    assert len(e.digest()) == 64


def test_tool_call_cannot_be_named_approval() -> None:
    with pytest.raises(EventError):
        Event.tool_call("approval", {"action": "send_email"})


def test_approval_kind_requires_reserved_name() -> None:
    with pytest.raises(EventError):
        Event("approval", "something_else", ())


@pytest.mark.parametrize(
    "bad",
    [1.5, True, None, [1], {"a": 1}, MAX_INT + 1, -MAX_INT - 1, "\ud800"],
)
def test_bad_argument_values_rejected(bad: object) -> None:
    with pytest.raises(EventError):
        Event.tool_call("t", {"x": bad})  # type: ignore[dict-item]


def test_bad_event_shapes_rejected() -> None:
    with pytest.raises(EventError):
        Event.tool_call("", {})
    with pytest.raises(EventError):
        Event.tool_call("t", {"": 1})
    with pytest.raises(EventError):
        Event("nonsense", "t", ())
    with pytest.raises(EventError):
        Event("tool_call", "t", (("b", 1), ("a", 2)))  # not sorted


def test_from_dict_roundtrip_and_errors() -> None:
    e = Event.tool_call("t", {"n": 3, "s": "x"})
    assert Event.from_dict(e.canonical()) == e
    assert Event.from_dict({"tool": "t"}) == Event.tool_call("t")
    with pytest.raises(EventError):
        Event.from_dict({"args": {}})
    with pytest.raises(EventError):
        Event.from_dict({"tool": "t", "args": [1]})


def test_get_and_sort_key() -> None:
    e = Event.tool_call("t", {"n": 3})
    assert e.get("n") == 3
    assert e.get("missing") is None
    assert sorted(["b", 2, "a", 1], key=scalar_sort_key) == [1, 2, "a", "b"]


# ---------------------------------------------------------------------------------- rel
UNIVERSE = (0, 1, 2, 3, "a", "b")


@st.composite
def rels(draw: st.DrawFn) -> Rel:
    vals = draw(st.sets(st.sampled_from(UNIVERSE)))
    return Rel(draw(st.booleans()), frozenset(vals))


@given(rels(), rels())
def test_rel_algebra_matches_truth_tables(a: Rel, b: Rel) -> None:
    for v in UNIVERSE:
        assert a.negate().contains(v) == (not a.contains(v))
        assert a.and_(b).contains(v) == (a.contains(v) and b.contains(v))
        assert a.or_(b).contains(v) == (a.contains(v) or b.contains(v))


@given(rels())
def test_rel_double_negation_and_constants(a: Rel) -> None:
    assert a.negate().negate() == a
    assert a.and_(ALL) == a
    assert a.or_(NONE) == a
    assert a.and_(NONE).values == frozenset() and not a.and_(NONE).cofinite
    assert a.or_(ALL).cofinite and a.or_(ALL).values == frozenset()


def test_rel_basics() -> None:
    assert single("x").contains("x") and not single("x").contains("y")
    assert ALL.truth and not NONE.truth
    assert not single(1).contains("1")  # type-strict
    assert Rel(False, frozenset({"b", 2, "a", 1})).canonical() == {
        "cof": False,
        "vals": [1, 2, "a", "b"],
    }


def test_rel_all_pairs_exhaustive() -> None:
    small = [Rel(c, frozenset(s)) for c in (False, True) for s in ([], [0], [1], [0, 1])]
    for a, b in itertools.product(small, small):
        for v in (0, 1, 2):
            assert a.and_(b).contains(v) == (a.contains(v) and b.contains(v))
            assert a.or_(b).contains(v) == (a.contains(v) or b.contains(v))
