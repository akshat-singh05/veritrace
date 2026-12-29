"""The tool adapter's own append-only store: single-use claims and receipts (SQLite, WAL).

Role in the invention (element 3 and the input to element 5's receipt matching): a token is
*claimed* here, atomically and durably, **before** the tool runs. The claim is unique per
nonce and per record, so one record can cause at most one execution, across restarts. The
receipt is appended after the tool returns. It is a separate database from the enforcer's
record store: the two parties keep separate evidence that the auditor can compare.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType

from veritrace.canon import canonical_json
from veritrace.record.capability import Receipt
from veritrace.record.store import StoreError

_SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    record_hash TEXT PRIMARY KEY,
    nonce       TEXT NOT NULL UNIQUE,
    claimed_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt BLOB NOT NULL
);
CREATE TRIGGER IF NOT EXISTS claims_no_update BEFORE UPDATE ON claims
BEGIN SELECT RAISE(ABORT, 'claims are append-only'); END;
CREATE TRIGGER IF NOT EXISTS claims_no_delete BEFORE DELETE ON claims
BEGIN SELECT RAISE(ABORT, 'claims are append-only'); END;
CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
"""


class ReceiptStore:
    """Claims and receipts for one tool adapter."""

    def __init__(self, path: Path, *, read_only: bool = False) -> None:
        self.read_only = read_only
        try:
            if read_only:
                uri = f"{Path(path).resolve().as_uri()}?mode=ro"
                self._db = sqlite3.connect(uri, uri=True, isolation_level=None)
                self._db.execute("SELECT 1 FROM receipts LIMIT 1")
            else:
                self._db = sqlite3.connect(path, isolation_level=None)
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=FULL")
                self._db.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open receipt store: {exc}") from exc

    def claim(self, record_hash: str, nonce: str, now_ms: int) -> bool:
        """Mark this token used. ``False`` if the nonce or the record was already used."""
        try:
            self._db.execute(
                "INSERT INTO claims (record_hash, nonce, claimed_at) VALUES (?, ?, ?)",
                (record_hash, nonce, now_ms),
            )
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error as exc:
            raise StoreError(f"cannot claim token: {exc}") from exc
        return True

    def add(self, receipt: Receipt) -> None:
        try:
            self._db.execute(
                "INSERT INTO receipts (receipt) VALUES (?)", (canonical_json(receipt.to_dict()),)
            )
        except sqlite3.Error as exc:
            raise StoreError(f"cannot store receipt: {exc}") from exc

    def iter_raw(self) -> Iterator[bytes]:
        """Stored receipt bytes, unparsed, so the auditor sees exactly what is on disk."""
        try:
            for (blob,) in self._db.execute("SELECT receipt FROM receipts ORDER BY id"):
                yield bytes(blob)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot read receipts: {exc}") from exc

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> ReceiptStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
