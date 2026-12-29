"""The external anchor: an append-only file of signed Merkle roots.

Role in the invention (element 5): it stands in for a transparency log held by another party.
Once a root is there, the enforcer cannot remove or rewrite the records under it without the
auditor noticing, including removing the newest ones, which a hash chain alone cannot show.

Honest limits: records not yet anchored are unprotected against truncation, and the file is
only as trustworthy as whoever holds it. No public testnet is used before the patent is filed.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from veritrace.anchor.merkle import root
from veritrace.canon import canonical_json, sha256_hex
from veritrace.pki.identity import Identity
from veritrace.record.schema import GENESIS_HASH, Hex64, Hex128
from veritrace.record.signing import sign_message
from veritrace.record.store import RecordStore

ANCHOR_DOMAIN = b"veritrace/anchor/v1\n"
DEFAULT_BATCH = 16
Count = Annotated[int, Field(ge=0, le=2**53 - 1)]


class Anchor(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    batch: Count
    first_seq: Count
    size: Annotated[int, Field(ge=1, le=2**53 - 1)]
    root: Hex64
    prev_anchor_hash: Hex64
    timestamp: Count
    submitter_cert_id: Hex64
    signature: Hex128

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def line(self) -> bytes:
        return canonical_json(self.to_dict())


def read_lines(path: Path) -> list[bytes]:
    """Raw anchor entries, unparsed (the auditor judges them)."""
    if not path.exists():
        return []
    return [line for line in path.read_bytes().split(b"\n") if line]


def leaves_of(store: RecordStore, first: int, size: int) -> list[bytes]:
    """Record hashes (recomputed from the stored bytes) for ``size`` records from ``first``."""
    leaves: list[bytes] = []
    for row in store.iter_rows(start=first):
        if len(leaves) == size or row.seq != first + len(leaves):
            break
        leaves.append(bytes.fromhex(sha256_hex(row.record_bytes)))
    return leaves


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def anchor_pending(
    store: RecordStore,
    path: Path,
    signer: Identity,
    *,
    batch_size: int = DEFAULT_BATCH,
    flush: bool = False,
    clock: Callable[[], int] = _now_ms,
) -> list[Anchor]:
    """Anchor every full batch not yet anchored (and the partial remainder if ``flush``)."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    lines = read_lines(path)
    previous = Anchor.model_validate_json(lines[-1]) if lines else None
    done = 0 if previous is None else previous.first_seq + previous.size
    batch = 0 if previous is None else previous.batch + 1
    prev_hash = GENESIS_HASH if previous is None else sha256_hex(previous.line())
    new: list[Anchor] = []
    while True:
        leaves = leaves_of(store, done, batch_size)
        if not leaves or (len(leaves) < batch_size and not flush):
            return new
        fields: dict[str, Any] = {
            "batch": batch,
            "first_seq": done,
            "size": len(leaves),
            "root": root(leaves).hex(),
            "prev_anchor_hash": prev_hash,
            "timestamp": clock(),
            "submitter_cert_id": signer.cert_id,
        }
        entry = Anchor.model_validate(
            {**fields, "signature": sign_message(ANCHOR_DOMAIN, fields, signer)}
        )
        with path.open("ab") as fh:
            fh.write(entry.line() + b"\n")
        new.append(entry)
        done, batch, prev_hash = done + len(leaves), batch + 1, sha256_hex(entry.line())
