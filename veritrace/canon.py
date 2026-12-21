"""Canonical JSON (RFC 8785, JCS) and SHA-256 helpers shared by policy, record and auditor.

Role in the invention: every hash and signature in VeriTrace (event digest, state digest,
policy hash, record hash) is computed over the JCS bytes of a structure, so any party that
rebuilds the same structure obtains byte-identical input and therefore the same digest.
This is what lets an independent auditor recompute a decision.

Kept as a tiny top-level module (not inside ``record``) so that ``policy`` and ``auditor``
can both use it without importing each other or any enforcement code.
"""

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785


def canonical_json(obj: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of a JSON-compatible object."""
    return rfc8785.dumps(obj)


def sha256_hex(data: bytes) -> str:
    """Lower-case hex SHA-256 of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """SHA-256 (hex) of the canonical JSON encoding of ``obj``."""
    return sha256_hex(canonical_json(obj))
