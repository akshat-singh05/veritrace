"""Syntax-tree nodes for the policy language (shared by parser, compiler and monitor).

Role in the invention (element 1): the compiled tree *is* the policy. ``canonical()`` turns
it into a JSON structure whose SHA-256 is the ``policy_hash`` committed in every record, so
a record names exactly the rules (and temporal-state layout) it was decided under.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any

from veritrace.policy.events import Scalar
from veritrace.policy.verdict import Verdict

#: Comparison operators usable on event arguments and on rule variables.
CMP_OPS = ("=", "!=", "=~", "!~", "<", "<=", ">", ">=", "IN", "NOT IN")
ORDER_OPS = ("<", "<=", ">", ">=")
COUNT_OPS = ("=", "!=", "<", "<=", ">", ">=")


# --------------------------------------------------------------------------- operands
@dataclass(frozen=True)
class Lit:
    """A literal string or integer."""

    value: Scalar


@dataclass(frozen=True)
class Var:
    """A rule variable written ``$name``; bound by the rule's trigger pattern."""

    name: str


@dataclass(frozen=True)
class SetLit:
    """A literal set of scalars (kept sorted and de-duplicated after compilation)."""

    values: tuple[Scalar, ...]


@dataclass(frozen=True)
class SetRef:
    """A reference to a named ``SET``; replaced by ``SetLit`` during compilation."""

    name: str


Operand = Lit | Var | SetLit | SetRef


# --------------------------------------------------------------------------- patterns
@dataclass(frozen=True)
class ArgPred:
    """One argument constraint inside an event pattern, e.g. ``path =~ "customers/*"``."""

    key: str
    op: str
    operand: Operand


@dataclass(frozen=True)
class Pattern:
    """An event pattern: tool name (or ``*``) plus argument constraints."""

    tool: str
    preds: tuple[ArgPred, ...]


# --------------------------------------------------------------------------- formulas
@dataclass(frozen=True)
class TrueF:
    """Constant true."""


@dataclass(frozen=True)
class FalseF:
    """Constant false."""


@dataclass(frozen=True)
class Atom:
    """True at a time step iff that step's event matches the pattern (temporal context only)."""

    pattern: Pattern


@dataclass(frozen=True)
class Cmp:
    """A predicate over rule variables and literals, e.g. ``$amount > 1000`` (top level only)."""

    left: Operand
    op: str
    right: Operand


@dataclass(frozen=True)
class MacroCall:
    """A call of a ``DEFINE``d predicate; replaced by its body during compilation."""

    name: str
    args: tuple[Operand, ...]


@dataclass(frozen=True)
class Not:
    """Negation."""

    item: Formula


@dataclass(frozen=True)
class And:
    """Conjunction of two or more formulas."""

    items: tuple[Formula, ...]


@dataclass(frozen=True)
class Or:
    """Disjunction of two or more formulas."""

    items: tuple[Formula, ...]


@dataclass(frozen=True)
class Once:
    """``ONCE phi``: phi held at some earlier step or now. ``id`` indexes its state slot."""

    item: Formula
    id: int = -1
    var: str | None = None


@dataclass(frozen=True)
class Hist:
    """``HISTORICALLY phi``: phi held at every step so far, including now."""

    item: Formula
    id: int = -1
    var: str | None = None


@dataclass(frozen=True)
class Prev:
    """``PREV phi``: phi held at the immediately preceding step (false at the first step)."""

    item: Formula
    id: int = -1
    var: str | None = None


@dataclass(frozen=True)
class Since:
    """``phi SINCE psi``: psi held at some step and phi has held at every step after it."""

    left: Formula
    right: Formula
    id: int = -1
    var: str | None = None


@dataclass(frozen=True)
class Count:
    """``COUNT(phi) op n``: number of steps (so far, including now) where phi held."""

    item: Formula
    op: str
    n: int
    id: int = -1
    var: str | None = None


Formula = (
    TrueF | FalseF | Atom | Cmp | MacroCall | Not | And | Or | Once | Hist | Prev | Since | Count
)
TemporalNode = Once | Hist | Prev | Since | Count


# --------------------------------------------------------------------------- rules, policy
@dataclass(frozen=True)
class Rule:
    """``VERDICT trigger IF condition``. ``pos`` is the source line, for error messages only."""

    id: str
    verdict: Verdict
    trigger: Pattern
    cond: Formula
    pos: int = field(default=0, metadata={"canon": False})


@dataclass(frozen=True)
class Macro:
    """A ``DEFINE name($p, ...) = body`` predicate macro (expanded away by the compiler)."""

    name: str
    params: tuple[str, ...]
    body: Formula
    pos: int = 0


def canonical(node: Any) -> Any:
    """Convert a node tree to plain JSON data; this is what the policy hash covers."""
    if isinstance(node, tuple):
        return [canonical(x) for x in node]
    if isinstance(node, Verdict):
        return node.value
    if is_dataclass(node) and not isinstance(node, type):
        out: dict[str, Any] = {"t": type(node).__name__}
        for f in fields(node):
            if f.metadata.get("canon", True):
                out[f.name] = canonical(getattr(node, f.name))
        return out
    return node
