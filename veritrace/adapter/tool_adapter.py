"""The tool side: execute only on a valid single-use token, and sign a receipt.

Role in the invention (element 3): this is what makes authorization *execution-bound*. The
tool functions are registered here and reachable only through ``authorize`` / ``execute``.
A call is refused unless it carries a token that (1) is signed by a trusted enforcer,
(2) names this adapter, (3) has not expired, (4) is for this tool and exactly these
arguments, and (5) has never been used. The claim is written before the tool runs
(at-most-once); the receipt is written after.

So a compromised agent or gateway-bypassing caller that reaches the tool server directly
gets nothing (threat model: direct tool call).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import ROLE_ENFORCER, ROLE_TOOL, Identity, PkiError, cert_public_key
from veritrace.pki.trust import TrustStore
from veritrace.policy import Event
from veritrace.policy.arguments import normalize_arguments, raw_arguments_digest
from veritrace.record.capability import (
    Receipt,
    Token,
    sign_receipt,
    token_signature_is_valid,
)
from veritrace.record.receipt_store import ReceiptStore

MAX_TTL_MS = 5 * 60_000


class Refused(Exception):
    """The adapter will not execute. ``code`` is a stable machine-readable reason."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code


@dataclass(frozen=True)
class Grant:
    """A verified and claimed token, waiting for the tool to run."""

    token: Token
    event_digest: str


def result_digest(result: Any) -> str:
    """Digest of a tool result: canonical JSON when possible, else of its ``repr``."""
    try:
        return sha256_hex(canonical_json(result))
    except (ValueError, TypeError, OverflowError):
        return sha256_hex(repr(result).encode("utf-8", "replace"))


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class ToolAdapter:
    """Guards a set of tools for one tool-adapter identity."""

    def __init__(
        self,
        identity: Identity,
        trust: TrustStore,
        store: ReceiptStore,
        *,
        clock: Callable[[], int] = _now_ms,
        max_skew_ms: int = 5_000,
    ) -> None:
        if identity.role != ROLE_TOOL or identity.private_key is None:
            raise ValueError("adapter needs a tool identity with its private key")
        self.identity = identity
        self._trust = trust
        self._store = store
        self._clock = clock
        self._skew = max_skew_ms
        self._tools: dict[str, Callable[..., Any]] = {}

    def register(self, name: str, fn: Callable[..., Any]) -> None:
        self._tools[name] = fn

    def authorize(self, tool: str, arguments: Mapping[str, Any] | None, token: object) -> Grant:
        """Check and consume ``token`` for this call. Raises ``Refused``; runs nothing."""
        try:
            return self._authorize(tool, arguments, token)
        except Refused:
            raise
        except Exception as exc:  # fail closed on anything unexpected
            raise Refused("adapter_error", f"{type(exc).__name__}: {exc}") from exc

    def _authorize(self, tool: str, arguments: Mapping[str, Any] | None, token: object) -> Grant:
        if token is None:
            raise Refused("no_token", "the call carries no execution token")
        try:
            parsed = Token.model_validate(token)
        except ValueError as exc:
            raise Refused("malformed_token", "not a well-formed token") from exc
        now = self._clock()
        try:
            cert = self._trust.lookup(parsed.enforcer_cert_id, (ROLE_ENFORCER,), now)
        except PkiError as exc:
            raise Refused("untrusted_signer", str(exc)) from exc
        if not token_signature_is_valid(parsed, cert_public_key(cert)):
            raise Refused("bad_signature", "token signature does not verify")
        if parsed.audience != self.identity.cert_id:
            raise Refused("wrong_audience", "token was issued for a different adapter")
        if parsed.expires_at - parsed.issued_at > MAX_TTL_MS:
            raise Refused("ttl_too_long", "token lifetime exceeds the adapter's limit")
        if now > parsed.expires_at:
            raise Refused("expired", "token has expired")
        if parsed.issued_at > now + self._skew:
            raise Refused("not_yet_valid", "token is from the future")
        if parsed.tool != tool:
            raise Refused("wrong_tool", "token is for a different tool")
        if raw_arguments_digest(arguments) != parsed.args_digest:
            raise Refused("wrong_arguments", "token is for different arguments")
        if tool not in self._tools:
            raise Refused("unknown_tool", f"no tool named {tool!r}")
        event = Event.tool_call(tool, normalize_arguments(arguments))
        if not self._store.claim(parsed.record_hash, parsed.nonce, now):
            raise Refused("replay", "token or record was already used")
        return Grant(parsed, event.digest())

    def complete(self, grant: Grant, status: str, result: Any) -> Receipt:
        """Sign and store the receipt for an executed (or failed) call."""
        token = grant.token
        receipt = sign_receipt(
            {
                "seq": token.seq,
                "record_hash": token.record_hash,
                "tool": token.tool,
                "args_digest": token.args_digest,
                "event_digest": grant.event_digest,
                "nonce": token.nonce,
                "status": status,
                "result_digest": result_digest(result),
                "timestamp": self._clock(),
                "adapter_cert_id": self.identity.cert_id,
            },
            self.identity,
        )
        self._store.add(receipt)
        return receipt

    def execute(
        self, tool: str, arguments: Mapping[str, Any] | None, token: object
    ) -> tuple[Any, Receipt]:
        """Authorize, run the registered tool, and receipt it."""
        grant = self.authorize(tool, arguments, token)
        try:
            result = self._tools[tool](**dict(arguments or {}))
        except Exception as exc:
            self.complete(grant, "error", type(exc).__name__)
            raise
        return result, self.complete(grant, "ok", result)
