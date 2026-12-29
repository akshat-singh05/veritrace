# Anchoring (Phase 7)

Records are grouped into batches; each batch gets one Merkle root (RFC 6962 / RFC 9162
construction, over the record hashes). The root is appended to a separate log as a signed entry
that also names the previous entry.

```powershell
python -m veritrace.anchor --db records.db --log anchors.jsonl --keys keys --enforcer enforcer-1 --flush
```

```powershell
python -m veritrace.auditor verify-anchors --db records.db --anchors anchors.jsonl --keys keys
```

An inclusion proof is the list of sibling hashes from a record to the root. `check_proof` needs
only the record bytes, the proof and the anchored root.

## What it adds, and what it does not

* Removing or rewriting anchored records is detected, including the newest ones, which a hash
  chain alone cannot show.
* Records not yet anchored are unprotected against removal. Anchoring is run on demand, not
  automatically by the gateway.
* The anchor file stands in for a log held by someone else. If the same party can rewrite both
  the records and the anchor file (and holds the enforcer key), it proves nothing.
* No public testnet is used before the provisional patent is filed (publication risk).

Merkle anchoring of audit logs is prior art. It is claimed only as a dependent feature of the
combination.

Tests: `tests/test_auditor_cli.py`.
