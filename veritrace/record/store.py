"""Append-only SQLite store for records (WAL mode).

Role in the invention (element 2): durable, ordered storage of signed records together with the
event each one decided. The event body is kept beside the record (its digest is inside the signed
record) because the record only commits to ``event_digest``.

Two layers of defence, neither of which is the real security:
* the writer appends inside ``BEGIN IMMEDIATE`` and checks that the new record extends the
  current tip exactly (right ``seq``, right ``prev_record_hash``), so concurrent writers cannot
  fork the chain;
* SQL triggers refuse UPDATE and DELETE.

The real protection against someone with file access is cryptographic: any edit, deletion or
reordering is detected by the verifier. The store hands back raw bytes and never interprets
them, so tampered data reaches the verifier unchanged.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from veritrace.canon import canonical_json, sha256_hex
from veritrace.policy.events import Event
from veritrace.record.schema import GENESIS_HASH, Record


class StoreError(RuntimeError):
    """The store refused an operation. Callers must fail closed."""


@dataclass(frozen=True)
class StoredRecord:
    """A row exactly as stored: raw bytes, not parsed, not trusted."""

    seq: int
    record_hash: str
    record_bytes: bytes
    event_bytes: bytes


_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    seq         INTEGER PRIMARY KEY,
    record_hash TEXT NOT NULL UNIQUE,
    record      BLOB NOT NULL,
    event       BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS attachments (digest TEXT PRIMARY KEY, body BLOB NOT NULL);
CREATE TRIGGER IF NOT EXISTS attachments_no_update BEFORE UPDATE ON attachments
BEGIN SELECT RAISE(ABORT, 'attachments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS attachments_no_delete BEFORE DELETE ON attachments
BEGIN SELECT RAISE(ABORT, 'attachments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS records_no_update BEFORE UPDATE ON records
BEGIN SELECT RAISE(ABORT, 'records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS records_no_delete BEFORE DELETE ON records
BEGIN SELECT RAISE(ABORT, 'records are append-only'); END;
"""


class RecordStore:
    """SQLite-backed record log. Use ``read_only=True`` for auditing."""

    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path)
        self.read_only = read_only
        try:
            if read_only:
                uri = f"{self.path.resolve().as_uri()}?mode=ro"
                self._db = sqlite3.connect(uri, uri=True, isolation_level=None)
            else:
                self._db = sqlite3.connect(self.path, isolation_level=None)
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=FULL")
                self._db.executescript(_SCHEMA)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open store {self.path}: {exc}") from exc

    def close(self) -> None:
        """Close the connection."""
        self._db.close()

    def __enter__(self) -> RecordStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------------- writing
    def append(self, record: Record, event: Event, attachment: bytes | None = None) -> str:
        """Append one record atomically. Returns its ``record_hash``.

        Refuses unless the record extends the current tip and matches its event.
        """
        if self.read_only:
            raise StoreError("store is read-only")
        event_bytes = canonical_json(event.canonical())
        if sha256_hex(event_bytes) != record.event_digest:
            raise StoreError("event does not match the record's event_digest")
        record_bytes = record.canonical_bytes()
        record_hash = sha256_hex(record_bytes)
        try:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                tip = self._db.execute(
                    "SELECT seq, record_hash FROM records ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                want_seq, want_prev = (0, GENESIS_HASH) if tip is None else (tip[0] + 1, tip[1])
                if record.seq != want_seq or record.prev_record_hash != want_prev:
                    raise StoreError(f"record does not extend the chain (expected seq {want_seq})")
                self._db.execute(
                    "INSERT INTO records (seq, record_hash, record, event) VALUES (?, ?, ?, ?)",
                    (record.seq, record_hash, record_bytes, event_bytes),
                )
                if attachment is not None:
                    self._db.execute(
                        "INSERT OR IGNORE INTO attachments (digest, body) VALUES (?, ?)",
                        (sha256_hex(attachment), attachment),
                    )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            raise StoreError(f"append failed: {exc}") from exc
        return record_hash

    # ------------------------------------------------------------------------- reading
    @staticmethod
    def _row(row: tuple[int, str, bytes, bytes]) -> StoredRecord:
        return StoredRecord(row[0], row[1], bytes(row[2]), bytes(row[3]))

    def tip(self) -> StoredRecord | None:
        """The row with the highest ``seq``, or ``None`` if empty."""
        row = self._db.execute(
            "SELECT seq, record_hash, record, event FROM records ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return None if row is None else self._row(row)

    def get_attachment(self, digest: str) -> bytes | None:
        """A signed document stored beside the chain (an approval), by SHA-256."""
        try:
            row = self._db.execute(
                "SELECT body FROM attachments WHERE digest = ?", (digest,)
            ).fetchone()
        except sqlite3.Error:
            return None
        return None if row is None else bytes(row[0])

    def get(self, seq: int) -> StoredRecord | None:
        """The row with this ``seq``, or ``None``."""
        row = self._db.execute(
            "SELECT seq, record_hash, record, event FROM records WHERE seq = ?", (seq,)
        ).fetchone()
        return None if row is None else self._row(row)

    def count(self) -> int:
        """Number of rows."""
        return int(self._db.execute("SELECT COUNT(*) FROM records").fetchone()[0])

    def iter_rows(self, start: int = 0) -> Iterator[StoredRecord]:
        """Rows with ``seq >= start`` in order."""
        cursor = self._db.execute(
            "SELECT seq, record_hash, record, event FROM records WHERE seq >= ? ORDER BY seq",
            (start,),
        )
        for row in cursor:
            yield self._row(row)
