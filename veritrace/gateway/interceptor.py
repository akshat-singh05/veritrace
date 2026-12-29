"""The fail-closed interceptor core.

Role in the invention (elements 1, 2 and the enforcement point for 3): every tool call from an
agent passes through ``Interceptor.decide`` *before* any effect. The decision is made by the
deterministic monitor and durably recorded as a signed, state-committed record (via the
recorder). A call may proceed only if the verdict is ALLOW **and** the record was stored.

Fail closed: if anything goes wrong (argument mapping, monitor, signer, store, or a bug), the
result is ``allowed=False``. ``decide`` never raises and never returns "allowed" on an error.
Calls that fail this way have *no* record (an unsigned record would prove nothing); the failure
is logged and counted in ``Interceptor.failures``.

With a ``TokenIssuer`` an allowed call also gets an execution token (element 3). With
``Escalations`` an ESCALATE verdict opens an approval request, and approved requests are
recorded as monitor events before the next call is decided (element 4).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from veritrace.escalation.queue import ApprovalQueue
from veritrace.escalation.service import apply_approvals
from veritrace.gateway.tokens import TokenIssuer
from veritrace.pki.trust import TrustStore
from veritrace.policy import Event, Verdict
from veritrace.policy.arguments import normalize_arguments, raw_arguments_digest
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
    token: dict[str, Any] | None = None  # execution token, only for an allowed call
    request_id: str | None = None  # pending approval request, only for ESCALATE

    def _why(self) -> str:
        return f"{self.reason}: {', '.join(self.rules)}" if self.rules else self.reason

    def message(self) -> str:
        """Text for the agent explaining a block. Never includes internal error details."""
        if self.allowed:
            return "allowed"
        if self.verdict is None:
            return "VeriTrace blocked this call: enforcement unavailable (failed closed)"
        if self.verdict is Verdict.ESCALATE:
            ask = f"; request {self.request_id}, retry after approval" if self.request_id else ""
            return f"VeriTrace blocked this call: human approval required ({self._why()}){ask}"
        return f"VeriTrace blocked this call: {self.verdict.value} ({self._why()})"


@dataclass(frozen=True)
class Escalations:
    """Where ESCALATE requests wait, and whom to trust when an answer comes back."""

    queue: ApprovalQueue
    trust: TrustStore


class ToolBlocked(Exception):
    """Raised by framework hooks when a call is not allowed."""

    def __init__(self, outcome: Outcome) -> None:
        super().__init__(outcome.message())
        self.outcome = outcome


class Interceptor:
    """Decides and records tool calls for one agent identity."""

    def __init__(
        self,
        recorder: Recorder,
        agent_cert_id: str,
        issuer: TokenIssuer | None = None,
        escalations: Escalations | None = None,
    ) -> None:
        if not _CERT_ID.fullmatch(agent_cert_id):
            raise ValueError("agent_cert_id must be a 64-character lower-case hex certificate id")
        self._recorder = recorder
        self.agent_cert_id = agent_cert_id
        self._issuer = issuer
        self._escalations = escalations
        self.failures = 0

    def decide(self, tool: str, arguments: Mapping[str, Any] | None = None) -> Outcome:
        """Decide and record one call. Never raises; ``allowed`` is True only for a stored ALLOW."""
        try:
            event = Event.tool_call(tool, normalize_arguments(arguments))
            # Computed before recording: a call that could not get a token is not recorded.
            args_digest = raw_arguments_digest(arguments) if self._issuer else ""
            desk = self._escalations
            if desk is not None:  # signed approvals enter the monitor first
                apply_approvals(desk.queue, self._recorder, desk.trust)
            recorded = self._recorder.record(event, self.agent_cert_id)
            decision = recorded.decision
            token = None
            if self._issuer is not None and decision.verdict is Verdict.ALLOW:
                token = self._issuer.issue(recorded, tool, args_digest).to_dict()
            request_id = None
            if desk is not None and decision.verdict is Verdict.ESCALATE:
                request_id = desk.queue.add(
                    recorded.record_hash,
                    self.agent_cert_id,
                    tool,
                    dict(event.args),
                    event.digest(),
                    recorded.record.timestamp,
                )
        except Exception as exc:  # fail closed on *anything*
            self.failures += 1
            log.error("enforcement failed for tool %r: %s: %s", tool, type(exc).__name__, exc)
            return Outcome(False, None, "enforcement error", error=f"{type(exc).__name__}: {exc}")
        return Outcome(
            allowed=decision.verdict is Verdict.ALLOW,
            verdict=decision.verdict,
            reason=decision.reason,
            seq=recorded.record.seq,
            record_hash=recorded.record_hash,
            rules=decision.matched_rules,
            token=token,
            request_id=request_id,
        )

    def call(
        self, tool: str, arguments: Mapping[str, Any] | None, forward: Callable[[], T]
    ) -> tuple[Outcome, T]:
        """Run ``forward`` only if the call is allowed; otherwise raise ``ToolBlocked``."""
        outcome = self.decide(tool, arguments)
        if not outcome.allowed:
            raise ToolBlocked(outcome)
        return outcome, forward()
