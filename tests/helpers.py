"""Shared helpers for policy tests."""

from __future__ import annotations

from collections.abc import Iterable

from veritrace.policy import Decision, Event, Monitor, MonitorState, load_policy
from veritrace.policy.compiler import Policy
from veritrace.policy.events import Scalar


def ev(tool: str, **args: Scalar) -> Event:
    """Build an event; the name ``approval`` builds an approval event."""
    if tool == "approval":
        return Event.approval(args)
    return Event.tool_call(tool, args)


def run(
    policy: Policy | str, events: Iterable[Event]
) -> tuple[list[Decision], MonitorState, Monitor]:
    """Replay events; return the decisions, the final state and the monitor."""
    pol = load_policy(policy) if isinstance(policy, str) else policy
    monitor = Monitor(pol)
    state = monitor.initial_state()
    decisions: list[Decision] = []
    for event in events:
        result = monitor.step(state, event)
        decisions.append(result.decision)
        state = result.state
    return decisions, state, monitor


def verdicts(policy: Policy | str, events: Iterable[Event]) -> list[str]:
    """Verdict names for a replayed trace."""
    return [d.verdict.value for d in run(policy, events)[0]]
