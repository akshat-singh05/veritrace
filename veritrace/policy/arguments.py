"""Turn real tool-call arguments into the monitor's input alphabet.

Role in the invention (elements 1 and 2): the monitor only sees strings and integers (see
``policy/events.py``) so that hashes and signatures are reproducible byte for byte. Real agent
frameworks pass booleans, floats, nulls, lists and objects. This module is the one place that maps
them down, deterministically, so the record always commits to what the monitor actually saw.

Mapping (documented in docs/gateway.md, invention-log D-025):

| Python value            | Event value                                              |
|-------------------------|----------------------------------------------------------|
| ``str``                 | itself                                                   |
| ``int`` in +/-(2^53-1)  | itself                                                   |
| ``int`` outside that    | its decimal string                                       |
| ``bool``                | ``"true"`` / ``"false"``                                 |
| ``None``                | ``"null"``                                               |
| finite ``float``        | its RFC 8785 text (e.g. ``0.5`` -> ``"0.5"``)            |
| ``list`` / ``dict``     | their RFC 8785 text, or ``"sha256:<digest>"`` if > 1024 chars |
| anything else, NaN, inf | refused (the call is blocked)                            |

The mapping can send two different raw values to the same event value (``True`` and ``"true"``).
That cannot turn a dangerous call into a safe-looking one, because the policy decides on the
mapped value and the record commits to that same value; Phase 4 additionally binds the
execution token to a digest of the *raw* arguments.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from veritrace.canon import canonical_json, digest, sha256_hex
from veritrace.policy.events import MAX_INT, Scalar

MAX_ARGS = 64
MAX_INLINE_CHARS = 1024


class ArgumentError(ValueError):
    """Arguments cannot be represented; the call must be blocked (fail closed)."""


def _convert(name: str, value: Any) -> Scalar:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return value if abs(value) <= MAX_INT else str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, float | list | tuple | dict):
        try:
            text = canonical_json(list(value) if isinstance(value, tuple) else value).decode()
        except (ValueError, TypeError, OverflowError) as exc:
            raise ArgumentError(f"argument {name!r} cannot be canonicalised: {exc}") from exc
        if isinstance(value, float) or len(text) <= MAX_INLINE_CHARS:
            return text
        return "sha256:" + digest(value)
    raise ArgumentError(f"argument {name!r}: unsupported type {type(value).__name__}")


def raw_arguments_digest(raw: Mapping[str, Any] | None) -> str:
    """SHA-256 of the RFC 8785 form of the *raw* arguments: what an execution token binds to.

    Unlike the monitor's mapping this keeps JSON types apart (``true`` and ``"true"`` differ).
    Raises ``ArgumentError`` for anything JCS cannot represent exactly (NaN, huge integers).
    """
    try:
        return sha256_hex(canonical_json(dict(raw or {})))
    except (ValueError, TypeError, OverflowError) as exc:
        raise ArgumentError(f"arguments cannot be canonicalised: {exc}") from exc


def normalize_arguments(raw: Mapping[str, Any] | None) -> dict[str, Scalar]:
    """Map raw tool arguments to ``{name: str | int}``. Raises ``ArgumentError`` if impossible."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ArgumentError(f"arguments must be an object, got {type(raw).__name__}")
    if len(raw) > MAX_ARGS:
        raise ArgumentError(f"too many arguments ({len(raw)} > {MAX_ARGS})")
    out: dict[str, Scalar] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key:
            raise ArgumentError("argument names must be non-empty strings")
        out[key] = _convert(key, value)
    return out
