"""The fail-closed interceptor core.

Role in the invention (elements 1, 2 and the enforcement point for 3): every tool call from an
agent passes through ``Interceptor.decide`` *before* any effect. The decision is made by the
deterministic monitor and durably recorded as a signed, state-committed record (via the
recorder). A call may proceed only if the verdict is ALLOW **and** the record was stored.

Fail closed: if anything goes wrong (argument mapping, monitor, signer, store, or a bug), the
result is ``allowed=False``. ``decide`` never raises and never returns "allowed" on an error.
Calls that fail this way have *no* record (an unsigned record would prove nothing); the failure
is logged and counted in ``Interceptor.failures``.

Not here: execution tokens and receipts (Phase 4) and escalation (Phase 5). Until then an
ESCALATE verdict simply blocks, and ALLOW is enforced by the gateway forwarding the call only
after the record exists. Phase 4 makes the *tool side* refuse any call without a token, so a
caller that bypasses the gateway is stopped too.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from veritrace.gateway.arguments import normalize_arguments
from veritrace.policy import Event, Verdict
from veritrace.record.recorder import Recorder

log = logging.getLogger("veritrace.gateway")

T = TypeVar("T")
_CERT_ID = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Outcome:
    """What the interceptor decided for one call."""

    allowed: bool
    verdict: Verdict | None  # None when no decision could be made (enforcement error)
    reason: str
    seq: int | None = None
    record_hash: str | None = None
    error: str | None = None
    rules: tuple[str, ...] = ()  # names of the policy rules that matched

    def _why(self) -> str:
        return f"{self.reason}: {', '.join(self.rules)}" if self.rules else self.reason

    def message(self) -> str:
        """Text for the agent explaining a block. Never includes internal error details."""
        if self.allowed:
            return "allowed"
        if self.verdict is None:
            return "VeriTrace blocked this call: enforcement unavailable (failed closed)"
        if self.verdict is Verdict.ESCALATE:
            return f"VeriTrace blocked this call: human approval required ({self._why()})"
        return f"VeriTrace blocked this call: {self.verdict.value} ({self._why()})"


class ToolBlocked(Exception):
    """Raised by framework hooks when a call is not allowed."""

    def __init__(self, outcome: Outcome) -> None:
        super().__init__(outcome.message())
        self.outcome = outcome


class Interceptor:
    """Decides and records tool calls for one agent identity."""

    def __init__(self, recorder: Recorder, agent_cert_id: str) -> None:
        if not _CERT_ID.fullmatch(agent_cert_id):
            raise ValueError("agent_cert_id must be a 64-character lower-case hex certificate id")
        self._recorder = recorder
        self.agent_cert_id = agent_cert_id
        self.failures = 0

    def decide(self, tool: str, arguments: Mapping[str, Any] | None = None) -> Outcome:
        """Decide and record one call. Never raises; ``allowed`` is True only for a stored ALLOW."""
        try:
            event = Event.tool_call(tool, normalize_arguments(arguments))
            recorded = self._recorder.record(event, self.agent_cert_id)
        except Exception as exc:  # fail closed on *anything*
            self.failures += 1
            log.error("enforcement failed for tool %r: %s: %s", tool, type(exc).__name__, exc)
            return Outcome(False, None, "enforcement error", error=f"{type(exc).__name__}: {exc}")
        decision = recorded.decision
        return Outcome(
            allowed=decision.verdict is Verdict.ALLOW,
            verdict=decision.verdict,
            reason=decision.reason,
            seq=recorded.record.seq,
            record_hash=recorded.record_hash,
            rules=decision.matched_rules,
        )

    def call(
        self, tool: str, arguments: Mapping[str, Any] | None, forward: Callable[[], T]
    ) -> tuple[Outcome, T]:
        """Run ``forward`` only if the call is allowed; otherwise raise ``ToolBlocked``."""
        outcome = self.decide(tool, arguments)
        if not outcome.allowed:
            raise ToolBlocked(outcome)
        return outcome, forward()
