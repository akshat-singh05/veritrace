"""The recorder: decide an event, sign the decision, append it. Enforcement side only.

Role in the invention (elements 1 and 2): the single place where a monitor decision becomes a
signed, chained, state-committed record. The independent auditor never imports this module
(enforced by ``tests/test_boundaries.py``).

Fail closed: any problem (monitor error, signing failure, store refusal, tip mismatch) raises
``RecorderError`` and leaves both the store and the in-memory state unchanged. The caller (the
gateway, Phase 3) must then block the tool call.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from veritrace.pki.identity import ROLE_ENFORCER, Identity
from veritrace.policy import Decision, Event, Monitor, MonitorState, Policy
from veritrace.record.schema import GENESIS_HASH, Record
from veritrace.record.signing import sign_record, signature_is_valid
from veritrace.record.store import RecordStore


class RecorderError(RuntimeError):
    """Recording failed; the action must not proceed."""


@dataclass(frozen=True)
class Recorded:
    """The result of recording one event."""

    record: Record
    decision: Decision
    record_hash: str
    next_state: MonitorState


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class Recorder:
    """Single-writer recorder bound to one policy and one enforcer identity."""

    def __init__(
        self,
        store: RecordStore,
        policy: Policy,
        enforcer: Identity,
        *,
        clock: Callable[[], int] = _now_ms,
    ) -> None:
        if enforcer.role != ROLE_ENFORCER or enforcer.private_key is None:
            raise RecorderError("recorder needs an enforcer identity with its private key")
        enforcer.check_key_matches_certificate()
        self._store = store
        self._policy = policy
        self._enforcer = enforcer
        self._clock = clock
        self._monitor = Monitor(policy)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._last_ts = 0
        self._state = self._monitor.initial_state()
        self._recover()

    def _recover(self) -> None:
        """Continue an existing chain: rebuild the tip's *next* state in O(1) and cross-check it."""
        tip = self._store.tip()
        if tip is None:
            return
        try:
            record = Record.model_validate(json.loads(tip.record_bytes))
            if record.policy_hash != self._policy.policy_hash:
                raise RecorderError("existing chain was written under a different policy")
            if record.enforcer_cert_id != self._enforcer.cert_id or not signature_is_valid(
                record, self._enforcer.public_key
            ):
                raise RecorderError("tip was not signed by this enforcer")
            prev = self._monitor.state_from_canonical(record.serialized_prev_state)
            event = Event.from_dict(json.loads(tip.event_bytes))
            result = self._monitor.step(prev, event)
        except RecorderError:
            raise
        except Exception as exc:  # fail closed on anything unexpected in stored data
            raise RecorderError(f"cannot recover from stored tip: {exc}") from exc
        if result.state.digest() != record.next_state_digest:
            raise RecorderError("stored tip does not reproduce its own next_state_digest")
        self._seq = record.seq + 1
        self._prev_hash = tip.record_hash
        self._last_ts = record.timestamp
        self._state = result.state

    @property
    def next_seq(self) -> int:
        """The ``seq`` the next record will get."""
        return self._seq

    def record(
        self, event: Event, agent_cert_id: str, *, attachment: bytes | None = None
    ) -> Recorded:
        """Decide ``event`` and durably record the decision. Raises ``RecorderError`` on failure."""
        with self._lock:
            try:
                prev_state = self._state
                result = self._monitor.step(prev_state, event)
                timestamp = max(self._clock(), self._last_ts)  # never goes backwards
                unsigned = {
                    "seq": self._seq,
                    "prev_record_hash": self._prev_hash,
                    "policy_hash": self._policy.policy_hash,
                    "prev_state_digest": prev_state.digest(),
                    "serialized_prev_state": prev_state.canonical(),
                    "event_digest": event.digest(),
                    "verdict": result.decision.verdict.value,
                    "next_state_digest": result.state.digest(),
                    "timestamp": timestamp,
                    "enforcer_cert_id": self._enforcer.cert_id,
                    "agent_cert_id": agent_cert_id,
                }
                record = sign_record(unsigned, self._enforcer)
                record_hash = self._store.append(record, event, attachment)
            except Exception as exc:  # fail closed: *any* failure means no record and no action
                raise RecorderError(f"could not record decision: {exc}") from exc
            self._seq = record.seq + 1
            self._prev_hash = record_hash
            self._last_ts = timestamp
            self._state = result.state
            return Recorded(record, result.decision, record_hash, result.state)
