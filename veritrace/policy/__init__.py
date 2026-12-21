"""Policy DSL, past-time LTL compiler and deterministic monitor with bounded state.

Role in the invention (element 1): computes verdict and next state from previous
state and a tool-call event. Pure and deterministic; no LLM and no I/O.

Typical use::

    policy = load_policy_file("policies/email/no_exfiltration.policy")
    monitor = Monitor(policy)
    state = monitor.initial_state()
    result = monitor.step(state, Event.tool_call("read_file", {"path": "customers/a.csv"}))
    state = result.state          # result.decision.verdict is ALLOW / DENY / ESCALATE

See ``docs/policy-language.md`` for the language and the state-size bound.
"""

from veritrace.policy.compiler import Policy, PolicyCompileError, load_policy, load_policy_file
from veritrace.policy.events import Event, EventError, Scalar
from veritrace.policy.monitor import Decision, Monitor, MonitorState, StateError, StepResult
from veritrace.policy.parser import PolicyError, PolicySyntaxError
from veritrace.policy.verdict import Verdict

__all__ = [
    "Decision",
    "Event",
    "EventError",
    "Monitor",
    "MonitorState",
    "Policy",
    "PolicyCompileError",
    "PolicyError",
    "PolicySyntaxError",
    "Scalar",
    "StateError",
    "StepResult",
    "Verdict",
    "load_policy",
    "load_policy_file",
]
