"""Verdicts and their precedence.

Role in the invention (element 1): the monitor's output alphabet. Precedence is
DENY > ESCALATE > ALLOW, so a single matching DENY rule always wins.
"""

from __future__ import annotations

from enum import StrEnum


class Verdict(StrEnum):
    """The three possible outcomes of a policy decision."""

    DENY = "DENY"
    ESCALATE = "ESCALATE"
    ALLOW = "ALLOW"


#: Highest precedence first.
PRECEDENCE: tuple[Verdict, ...] = (Verdict.DENY, Verdict.ESCALATE, Verdict.ALLOW)


def strongest(verdicts: set[Verdict]) -> Verdict | None:
    """Return the highest-precedence verdict in ``verdicts``, or ``None`` if empty."""
    for v in PRECEDENCE:
        if v in verdicts:
            return v
    return None
