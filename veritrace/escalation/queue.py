"""The pending-approval queue (SQLite), shared by the gateway and the approver's tool.

Role in the invention (element 4): when the monitor says ESCALATE, the request is parked here
until a human decides. This is a work queue, not evidence: the evidence is the ESCALATE record,
the signed approval and the approval record in the chain.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType

_SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id            TEXT PRIMARY KEY,
    record_hash   TEXT NOT NULL UNIQUE,
    agent_cert_id TEXT NOT NULL,
    tool          TEXT NOT NULL,
    args          TEXT NOT NULL,
    call          TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    status        TEXT NOT NULL,
    approval      BLOB
);
"""

PENDING, APPROVED, REJECTED, APPLIED = "pending", "approved", "rejected", "applied"


class QueueError(RuntimeError):
    """The queue could not be read or written."""


@dataclass(frozen=True)
class Request:
    id: str
    record_hash: str
    agent_cert_id: str
    tool: str
    args: dict[str, str | int]
    call: str
    created_at: int
    status: str
    approval: bytes | None


class ApprovalQueue:
    def __init__(self, path: Path) -> None:
        try:
            self._db = sqlite3.connect(path, isolation_level=None)
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise QueueError(f"cannot open approval queue: {exc}") from exc

    def add(
        self,
        record_hash: str,
        agent_cert_id: str,
        tool: str,
        args: dict[str, str | int],
        call: str,
        now_ms: int,
    ) -> str:
        """Park a request and return its id. A still-pending request for the same call is reused."""
        open_one = self._query(
            "WHERE call = ? AND agent_cert_id = ? AND status = ?", (call, agent_cert_id, PENDING)
        )
        if open_one:
            return open_one[0].id
        request_id = record_hash[:12]
        self._write(
            "INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)",
            (request_id, record_hash, agent_cert_id, tool, json.dumps(args), call, now_ms, PENDING),
        )
        return request_id

    def get(self, request_id: str) -> Request | None:
        found = self._query("WHERE id = ?", (request_id,))
        return found[0] if found else None

    def with_status(self, status: str) -> list[Request]:
        return self._query("WHERE status = ?", (status,))

    def move(self, request_id: str, old: str, new: str, approval: bytes | None = None) -> bool:
        """Atomically change status; ``False`` if the request was not in ``old``."""
        return (
            self._write(
                "UPDATE requests SET status = ?, approval = COALESCE(?, approval) "
                "WHERE id = ? AND status = ?",
                (new, approval, request_id, old),
            )
            == 1
        )

    def _write(self, sql: str, params: tuple[object, ...]) -> int:
        try:
            return self._db.execute(sql, params).rowcount
        except sqlite3.Error as exc:
            raise QueueError(f"approval queue write failed: {exc}") from exc

    def _query(self, where: str, params: tuple[object, ...]) -> list[Request]:
        try:
            rows = self._db.execute(
                f"SELECT * FROM requests {where} ORDER BY created_at, id", params
            ).fetchall()
        except sqlite3.Error as exc:
            raise QueueError(f"approval queue read failed: {exc}") from exc
        return [
            Request(
                id=r[0],
                record_hash=r[1],
                agent_cert_id=r[2],
                tool=r[3],
                args=json.loads(r[4]),
                call=r[5],
                created_at=r[6],
                status=r[7],
                approval=r[8],
            )
            for r in rows
        ]

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> ApprovalQueue:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
