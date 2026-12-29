"""Issue execution tokens for stored ALLOW decisions.

Role in the invention (element 3): a token exists only for a decision that already has a
signed, stored record, and it names that record (``record_hash``, ``seq``,
``next_state_digest``), one tool, the digest of the exact raw arguments, one adapter, and a
short lifetime.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable

from veritrace.pki.identity import Identity
from veritrace.record.capability import Token, sign_token
from veritrace.record.recorder import Recorded

DEFAULT_TTL_MS = 30_000


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class TokenIssuer:
    """Signs tokens for one tool adapter (``audience``)."""

    def __init__(
        self,
        enforcer: Identity,
        audience: str,
        *,
        ttl_ms: int = DEFAULT_TTL_MS,
        clock: Callable[[], int] = _now_ms,
    ) -> None:
        self._enforcer = enforcer
        self.audience = audience
        self.ttl_ms = ttl_ms
        self._clock = clock

    def issue(self, recorded: Recorded, tool: str, args_digest: str) -> Token:
        now = self._clock()
        return sign_token(
            {
                "seq": recorded.record.seq,
                "record_hash": recorded.record_hash,
                "next_state_digest": recorded.record.next_state_digest,
                "tool": tool,
                "args_digest": args_digest,
                "nonce": secrets.token_hex(16),
                "audience": self.audience,
                "issued_at": now,
                "expires_at": now + self.ttl_ms,
                "enforcer_cert_id": self._enforcer.cert_id,
            },
            self._enforcer,
        )
