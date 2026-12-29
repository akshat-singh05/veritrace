"""The deterministic temporal monitor: ``step(state, event) -> (decision, next_state)``.

Role in the invention (elements 1, 2 and 5): this is the function delta of the patent claims.
It is a *pure function*: no clock, no randomness, no I/O, no LLM. Given the same policy,
previous state and event it always returns the same verdict and the same next state, which is
exactly what lets an independent auditor re-run a single decision from the stored previous
state (``serialized_prev_state``) and compare the result with the signed record.

Semantics (standard past-time temporal logic, evaluated incrementally):

* ``PREV p``        true now iff p was true at the previous step (false at the first step)
* ``ONCE p``        true now iff p is true now or was true at any earlier step
* ``HISTORICALLY p`` true now iff p was true at every step so far (including now)
* ``p SINCE q``     true now iff q was true at some step and p has held at every step after it
* ``COUNT(p) op n`` the number of steps so far (including now) at which p was true, compared to n

Every step the monitor sees advances the state, whatever the verdict ("attempt semantics"):
a denied call still counts as having been attempted.

Fail closed: if an event would push state past its bound, the verdict is DENY and the state
is left unchanged (``REASON_STATE_BOUND``). Malformed events never reach the monitor
(``Event`` validates on construction); a caller that catches that error must also deny.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from veritrace.canon import canonical_json, sha256_hex
from veritrace.policy.compiler import Policy
from veritrace.policy.events import KIND_APPROVAL, KIND_TOOL_CALL, Event, Scalar
from veritrace.policy.nodes import (
    ORDER_OPS,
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
    Pattern,
    Prev,
    SetLit,
    Since,
    TrueF,
    Var,
)
from veritrace.policy.rel import ALL, MAX_BOUND_LEN, NONE, Rel, single
from veritrace.policy.verdict import Verdict, strongest

REASON_RULE = "rule"
REASON_DEFAULT = "default"
REASON_APPROVAL = "approval_event"
REASON_STATE_BOUND = "state_bound"
REASON_APPROVED = "approved"
_DIGEST = re.compile(r"[0-9a-f]{64}")
STATE_FORMAT_VERSION = 1

SlotValue = Rel | int


class StateBoundExceeded(Exception):
    """Internal: applying the event would exceed the policy's state bounds."""


class StateError(ValueError):
    """A serialized state is malformed or does not fit the policy. Treat as tampering."""


# ---------------------------------------------------------------------------------- state
@dataclass(frozen=True)
class MonitorState:
    """The monitor's entire memory: one slot per temporal operator (a set or a counter)."""

    slots: tuple[SlotValue, ...]
    #: Digests of calls a human has approved and that have not run yet (sorted, single-use).
    grants: tuple[str, ...] = ()

    def canonical(self) -> dict[str, Any]:
        """Canonical JSON structure; its JCS bytes are ``serialized_prev_state`` in a record."""
        nodes: list[dict[str, Any]] = [
            s.canonical() if isinstance(s, Rel) else {"n": s} for s in self.slots
        ]
        out: dict[str, Any] = {"v": STATE_FORMAT_VERSION, "nodes": nodes}
        if self.grants:
            out["grants"] = list(self.grants)
        return out

    def serialize(self) -> bytes:
        """Canonical bytes of the state."""
        return canonical_json(self.canonical())

    def digest(self) -> str:
        """SHA-256 of the canonical bytes: ``prev_state_digest`` / ``next_state_digest``."""
        return sha256_hex(self.serialize())


@dataclass(frozen=True)
class Decision:
    """The monitor's answer for one event."""

    verdict: Verdict
    matched_rules: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class StepResult:
    """Decision plus the state after the event."""

    decision: Decision
    state: MonitorState


# ----------------------------------------------------------------------------- matching
def _same(a: Scalar, b: Scalar) -> bool:
    return type(a) is type(b) and a == b


def eval_op(op: str, left: Scalar, right: Scalar | tuple[Scalar, ...]) -> bool:
    """Apply a comparison. Type-strict: ``1`` never equals ``"1"``; ordering is integers only."""
    if op in ("IN", "NOT IN"):
        if not isinstance(right, tuple):
            return False
        found = any(_same(left, x) for x in right)
        return found if op == "IN" else not found
    if isinstance(right, tuple):
        return False
    if op == "=":
        return _same(left, right)
    if op == "!=":
        return not _same(left, right)
    if op in ("=~", "!~"):
        if not isinstance(left, str) or not isinstance(right, str):
            return False
        matched = fnmatchcase(left, right)
        return matched if op == "=~" else not matched
    if op in ORDER_OPS:
        if isinstance(left, str) or isinstance(right, str):
            return False
        return {"<": left < right, "<=": left <= right, ">": left > right, ">=": left >= right}[op]
    return False


def match_pattern(pat: Pattern, event: Event) -> dict[str, Scalar] | None:
    """Match an event against a pattern; return variable bindings, or ``None`` if no match.

    A missing argument fails every constraint on it (including ``!=`` and ``NOT IN``).
    ``*`` matches any tool call but never an approval.
    """
    if pat.tool == "*":
        if event.kind != KIND_TOOL_CALL:
            return None
    elif pat.tool != event.tool:
        return None
    binds: dict[str, Scalar] = {}
    for pred in pat.preds:
        value = event.get(pred.key)
        if value is None:
            return None
        operand = pred.operand
        if isinstance(operand, Var):
            if operand.name in binds and not _same(binds[operand.name], value):
                return None
            binds[operand.name] = value
        elif isinstance(operand, Lit):
            if not eval_op(pred.op, value, operand.value):
                return None
        elif isinstance(operand, SetLit):
            if not eval_op(pred.op, value, operand.values):
                return None
        else:  # pragma: no cover - SetRef is removed by the compiler
            return None
    return binds


def _operand_value(o: Operand, binds: Mapping[str, Scalar]) -> Scalar | tuple[Scalar, ...]:
    if isinstance(o, Var):
        return binds[o.name]
    if isinstance(o, Lit):
        return o.value
    if isinstance(o, SetLit):
        return o.values
    raise StateError("unresolved operand")  # pragma: no cover


# ------------------------------------------------------------------------------ evaluation
def _atom_rel(pat: Pattern, event: Event) -> Rel:
    binds = match_pattern(pat, event)
    if binds is None:
        return NONE
    if not binds:
        return ALL
    # The compiler guarantees at most one variable per outermost temporal formula, and
    # match_pattern merges repeated uses of it, so exactly one value is bound here.
    (value,) = binds.values()
    if isinstance(value, str) and len(value) > MAX_BOUND_LEN:
        raise StateBoundExceeded
    return single(value)


def _compare_count(c: int, op: str, n: int) -> bool:
    return {"=": c == n, "!=": c != n, "<": c < n, "<=": c <= n, ">": c > n, ">=": c >= n}[op]


def _eval_rel(
    node: Formula, event: Event, prev: tuple[SlotValue, ...], new: list[SlotValue]
) -> Rel:
    """Evaluate a formula in temporal context, updating ``new`` for every temporal slot.

    All children are always evaluated (no short-circuit) so that every nested operator's
    state advances on every event.
    """
    if isinstance(node, TrueF):
        return ALL
    if isinstance(node, FalseF):
        return NONE
    if isinstance(node, Atom):
        return _atom_rel(node.pattern, event)
    if isinstance(node, Not):
        return _eval_rel(node.item, event, prev, new).negate()
    if isinstance(node, And | Or):
        rels = [_eval_rel(i, event, prev, new) for i in node.items]
        out = rels[0]
        for r in rels[1:]:
            out = out.and_(r) if isinstance(node, And) else out.or_(r)
        return out
    if isinstance(node, Once):
        now = _slot_rel(prev[node.id]).or_(_eval_rel(node.item, event, prev, new))
        new[node.id] = now
        return now
    if isinstance(node, Hist):
        now = _slot_rel(prev[node.id]).and_(_eval_rel(node.item, event, prev, new))
        new[node.id] = now
        return now
    if isinstance(node, Prev):
        out = _slot_rel(prev[node.id])
        new[node.id] = _eval_rel(node.item, event, prev, new)
        return out
    if isinstance(node, Since):
        left = _eval_rel(node.left, event, prev, new)
        right = _eval_rel(node.right, event, prev, new)
        now = right.or_(left.and_(_slot_rel(prev[node.id])))
        new[node.id] = now
        return now
    if isinstance(node, Count):
        hit = _eval_rel(node.item, event, prev, new).truth
        counter = _slot_count(prev[node.id])
        counter = min(counter + (1 if hit else 0), node.n + 1)  # saturate: bounded
        new[node.id] = counter
        return ALL if _compare_count(counter, node.op, node.n) else NONE
    raise StateError(f"unexpected {type(node).__name__} in temporal context")  # pragma: no cover


def _slot_rel(v: SlotValue) -> Rel:
    if not isinstance(v, Rel):
        raise StateError("state slot has the wrong type")  # pragma: no cover
    return v


def _slot_count(v: SlotValue) -> int:
    if isinstance(v, Rel):
        raise StateError("state slot has the wrong type")  # pragma: no cover
    return v


def _eval_top(node: Formula, binds: Mapping[str, Scalar], roots: Mapping[int, Rel]) -> bool:
    """Evaluate a rule condition for one concrete set of variable bindings."""
    if isinstance(node, TrueF):
        return True
    if isinstance(node, FalseF):
        return False
    if isinstance(node, Cmp):
        return eval_op(
            node.op,
            _scalar(_operand_value(node.left, binds)),
            _operand_value(node.right, binds),
        )
    if isinstance(node, Not):
        return not _eval_top(node.item, binds, roots)
    if isinstance(node, And):
        return all(_eval_top(i, binds, roots) for i in node.items)
    if isinstance(node, Or):
        return any(_eval_top(i, binds, roots) for i in node.items)
    if isinstance(node, Once | Hist | Prev | Since | Count):
        rel = roots[node.id]
        return rel.contains(binds[node.var]) if node.var is not None else rel.truth
    raise StateError(f"unexpected {type(node).__name__} at top level")  # pragma: no cover


def _scalar(v: Scalar | tuple[Scalar, ...]) -> Scalar:
    if isinstance(v, tuple):
        raise StateError("set used as a scalar")  # pragma: no cover
    return v


# ------------------------------------------------------------------------------- monitor
class Monitor:
    """Executes a compiled ``Policy``. Holds no mutable state: state is passed in and out."""

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def initial_state(self) -> MonitorState:
        """State before any event: nothing seen, so ONCE/PREV/SINCE/COUNT start false/zero."""
        slots: list[SlotValue] = [0 if kind == "count" else NONE for kind in self.policy.kinds]
        for root in self.policy.roots:
            _init_hist(root, slots)
        return MonitorState(tuple(slots))

    def step(self, state: MonitorState, event: Event) -> StepResult:
        """Decide one event. Pure: same inputs always give the same ``StepResult``."""
        policy = self.policy
        new: list[SlotValue] = list(state.slots)
        root_rels: dict[int, Rel] = {}
        try:
            for root in policy.roots:
                root_rels[root.id] = _eval_rel(root, event, state.slots, new)
            for slot in new:
                if isinstance(slot, Rel) and len(slot.values) > policy.limit:
                    raise StateBoundExceeded
        except StateBoundExceeded:
            return StepResult(Decision(Verdict.DENY, (), REASON_STATE_BOUND), state)
        grants = state.grants
        if event.kind == KIND_APPROVAL:
            call = event.get("call")
            if isinstance(call, str) and _DIGEST.fullmatch(call):
                grants = tuple(sorted({*grants, call}))
                if len(grants) > policy.limit:
                    return StepResult(Decision(Verdict.DENY, (), REASON_STATE_BOUND), state)
        next_state = MonitorState(tuple(new), grants)
        if event.kind == KIND_APPROVAL:
            # Approvals are inputs that advance state; they are never themselves refused here.
            return StepResult(Decision(Verdict.ALLOW, (), REASON_APPROVAL), next_state)
        fired: list[str] = []
        verdicts: set[Verdict] = set()
        for rule in policy.rules:
            binds = match_pattern(rule.trigger, event)
            if binds is not None and _eval_top(rule.cond, binds, root_rels):
                fired.append(rule.id)
                verdicts.add(rule.verdict)
        winner = strongest(verdicts)
        reason = REASON_RULE
        if winner is None:
            winner, reason = policy.default, REASON_DEFAULT
        if winner is Verdict.ESCALATE and grants and event.digest() in grants:
            # A human approved exactly this call: allow it once and use the grant up.
            # DENY is never overridden by a grant.
            left = tuple(g for g in grants if g != event.digest())
            return StepResult(
                Decision(Verdict.ALLOW, tuple(fired), REASON_APPROVED),
                MonitorState(tuple(new), left),
            )
        return StepResult(Decision(winner, tuple(fired), reason), next_state)

    def state_from_canonical(self, data: Mapping[str, Any]) -> MonitorState:
        """Rebuild and validate a state from its canonical form (used by the auditor).

        Rejects anything that is not exactly what ``MonitorState.canonical`` can produce for
        this policy: wrong version, wrong slot count or type, unsorted or duplicate values,
        oversized sets, out-of-range counters. A tampered state therefore cannot be loaded.
        """
        if data.get("v") != STATE_FORMAT_VERSION or set(data) - {"grants"} != {"v", "nodes"}:
            raise StateError("unsupported state format")
        nodes = data["nodes"]
        kinds = self.policy.kinds
        if not isinstance(nodes, list) or len(nodes) != len(kinds):
            raise StateError("state does not match the policy's slot layout")
        slots: list[SlotValue] = []
        for raw, kind in zip(nodes, kinds, strict=True):
            slots.append(self._load_slot(raw, kind))
        grants = data.get("grants", [])
        if (
            not isinstance(grants, list)
            or len(grants) > self.policy.limit
            or not all(isinstance(g, str) and _DIGEST.fullmatch(g) for g in grants)
            or grants != sorted(set(grants))
        ):
            raise StateError("malformed grants")
        state = MonitorState(tuple(slots), tuple(grants))
        if state.canonical() != dict(data):
            raise StateError("state is not in canonical form")
        return state

    def _load_slot(self, raw: object, kind: str) -> SlotValue:
        if not isinstance(raw, dict):
            raise StateError("slot must be an object")
        if kind == "count":
            n = raw.get("n")
            if set(raw) != {"n"} or isinstance(n, bool) or not isinstance(n, int) or n < 0:
                raise StateError("bad counter slot")
            return n
        vals = raw.get("vals")
        cof = raw.get("cof")
        if set(raw) != {"cof", "vals"} or not isinstance(cof, bool) or not isinstance(vals, list):
            raise StateError("bad set slot")
        if len(vals) > self.policy.limit:
            raise StateError("set slot exceeds the policy limit")
        for v in vals:
            if isinstance(v, bool) or not isinstance(v, str | int):
                raise StateError("bad value in set slot")
        return Rel(cof, frozenset(vals))


def _init_hist(node: Formula, slots: list[SlotValue]) -> None:
    """HISTORICALLY starts true (vacuously true before any event)."""
    if isinstance(node, Hist):
        slots[node.id] = ALL
    if isinstance(node, Not | Once | Hist | Prev | Count):
        _init_hist(node.item, slots)
    elif isinstance(node, And | Or):
        for item in node.items:
            _init_hist(item, slots)
    elif isinstance(node, Since):
        _init_hist(node.left, slots)
        _init_hist(node.right, slots)
