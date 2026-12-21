"""Events: the input alphabet of the monitor.

Role in the invention (elements 1 and 2): an event is a tool call (or a signed human
approval) in a form that is small, hashable and canonical. ``Event.digest()`` is the
``event_digest`` committed in every audit record.

Design points:
* Argument values are ``str`` or ``int`` only. No floats (not canonical across languages),
  no booleans (``True == 1`` in Python would blur set membership), no nesting. Money should
  be passed as integer minor units (cents). The gateway flattens or digests anything richer.
* Integers are limited to the JSON-safe range (+/- 2**53 - 1) so JCS is exact.
* ``approval`` is a reserved kind. A tool call can never be *named* ``approval``, so an agent
  cannot forge an approval event by calling a tool with that name.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from veritrace.canon import digest

Scalar = str | int

MAX_INT = 2**53 - 1
KIND_TOOL_CALL = "tool_call"
KIND_APPROVAL = "approval"
APPROVAL_TOOL = "approval"


class EventError(ValueError):
    """Raised when an event is malformed. Callers must treat this as fail-closed."""


def scalar_sort_key(value: Scalar) -> tuple[int, int, str]:
    """Total order over scalars: integers first (numeric), then strings (code point order)."""
    if isinstance(value, str):
        return (1, 0, value)
    return (0, value, "")


def _check_scalar(what: str, value: object) -> Scalar:
    if isinstance(value, bool) or not isinstance(value, str | int):
        raise EventError(f"{what}: only str and int values are allowed, got {type(value).__name__}")
    if isinstance(value, int) and abs(value) > MAX_INT:
        raise EventError(f"{what}: integer outside the JSON-safe range")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EventError(f"{what}: string is not valid Unicode") from exc
    return value


@dataclass(frozen=True)
class Event:
    """One tool call or approval, with arguments held as a sorted tuple of pairs."""

    kind: str
    tool: str
    args: tuple[tuple[str, Scalar], ...]

    def __post_init__(self) -> None:
        if self.kind not in (KIND_TOOL_CALL, KIND_APPROVAL):
            raise EventError(f"unknown event kind {self.kind!r}")
        if not self.tool or not isinstance(self.tool, str):
            raise EventError("tool name must be a non-empty string")
        if self.kind == KIND_TOOL_CALL and self.tool == APPROVAL_TOOL:
            raise EventError("'approval' is a reserved name and cannot be a tool call")
        if self.kind == KIND_APPROVAL and self.tool != APPROVAL_TOOL:
            raise EventError("approval events must use the tool name 'approval'")
        keys = [k for k, _ in self.args]
        if keys != sorted(set(keys)):
            raise EventError("event args must be sorted by key with no duplicates")
        for key, value in self.args:
            if not key or not isinstance(key, str):
                raise EventError("argument names must be non-empty strings")
            _check_scalar(f"argument {key!r}", value)

    @classmethod
    def tool_call(cls, tool: str, args: Mapping[str, Scalar] | None = None) -> Event:
        """Build a tool-call event."""
        return cls(KIND_TOOL_CALL, tool, _sorted_pairs(args))

    @classmethod
    def approval(cls, args: Mapping[str, Scalar] | None = None) -> Event:
        """Build an approval event (the monitor-side form of a signed human approval)."""
        return cls(KIND_APPROVAL, APPROVAL_TOOL, _sorted_pairs(args))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Event:
        """Rebuild an event from its canonical dict form (used by the CLI and the auditor)."""
        kind = data.get("kind", KIND_TOOL_CALL)
        tool = data.get("tool")
        args = data.get("args", {})
        if not isinstance(tool, str) or not isinstance(args, Mapping):
            raise EventError("event needs a string 'tool' and an object 'args'")
        return cls(str(kind), tool, _sorted_pairs(args))

    def get(self, key: str) -> Scalar | None:
        """Return the argument value for ``key`` or ``None`` if absent."""
        for k, v in self.args:
            if k == key:
                return v
        return None

    def canonical(self) -> dict[str, Any]:
        """The JSON-compatible structure that is hashed (JCS sorts object keys itself)."""
        return {"kind": self.kind, "tool": self.tool, "args": dict(self.args)}

    def digest(self) -> str:
        """SHA-256 of the canonical event: the ``event_digest`` of an audit record."""
        return digest(self.canonical())


def _sorted_pairs(args: Mapping[str, Scalar] | None) -> tuple[tuple[str, Scalar], ...]:
    if not args:
        return ()
    return tuple(sorted(args.items()))
