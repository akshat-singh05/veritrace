"""State-committed signed audit record: schema, JCS canonicalization, hashing, chain.

Role in the invention (element 2, and shared schema for elements 3 and 5): each record commits
to previous state, event, policy, verdict and next state. Token and receipt
schemas also live here so the auditor can use them without importing enforcement code.
Implemented in Phase 2 (records); tokens and receipts follow in Phase 4.

``schema``, ``signing`` and ``store`` are shared with the auditor. ``recorder`` is the
enforcement-side writer and must not be imported by the auditor.
"""

from veritrace.record.schema import GENESIS_HASH, Record
from veritrace.record.signing import SIGN_DOMAIN, sign_record, signature_is_valid
from veritrace.record.store import RecordStore, StoredRecord, StoreError

__all__ = [
    "GENESIS_HASH",
    "SIGN_DOMAIN",
    "Record",
    "RecordStore",
    "StoreError",
    "StoredRecord",
    "sign_record",
    "signature_is_valid",
]
