"""Finite/cofinite sets of parameter values: the state of one temporal operator.

Role in the invention (element 1): this is why the monitor state is *small and bounded*
even for policies with parameters. A temporal operator over a rule variable (for example
``ONCE(approval(payee=$x))``) is true for some set of values of ``$x``. We store that set
exactly, either as a finite set ("true for exactly these values") or as a cofinite set
("true for every value except these"). Both are closed under AND / OR / NOT, so the monitor
never has to approximate. Without a rule variable the set is either ALL (true) or NONE (false).

The number of stored values is capped by the policy's ``LIMIT``; see ``monitor.py`` for what
happens at the cap (fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass

from veritrace.policy.events import Scalar, scalar_sort_key


@dataclass(frozen=True)
class Rel:
    """A set of parameter values: exactly ``values``, or everything except ``values``."""

    cofinite: bool
    values: frozenset[Scalar]

    def contains(self, value: Scalar) -> bool:
        """Is the formula true for this parameter value?"""
        return (value in self.values) != self.cofinite

    @property
    def truth(self) -> bool:
        """Truth value of a parameter-free formula (its set is then ALL or NONE)."""
        return self.cofinite

    def negate(self) -> Rel:
        """Logical NOT."""
        return Rel(not self.cofinite, self.values)

    def and_(self, other: Rel) -> Rel:
        """Logical AND (set intersection, handling complements)."""
        if not self.cofinite and not other.cofinite:
            return Rel(False, self.values & other.values)
        if not self.cofinite:
            return Rel(False, self.values - other.values)
        if not other.cofinite:
            return Rel(False, other.values - self.values)
        return Rel(True, self.values | other.values)

    def or_(self, other: Rel) -> Rel:
        """Logical OR (De Morgan dual of AND)."""
        return self.negate().and_(other.negate()).negate()

    def canonical(self) -> dict[str, object]:
        """Canonical JSON form with values in a fixed total order."""
        return {"cof": self.cofinite, "vals": sorted(self.values, key=scalar_sort_key)}


#: A rule variable value longer than this (in characters) cannot be stored in monitor state;
#: the event is then denied (fail closed). It is one of the three constants that make the
#: state-size bound in ``Policy.max_state_bytes`` a real, checkable upper bound.
MAX_BOUND_LEN = 256

ALL = Rel(True, frozenset())
NONE = Rel(False, frozenset())


def single(value: Scalar) -> Rel:
    """The set containing exactly one value."""
    return Rel(False, frozenset({value}))
