# Record format, PKI and verification (Phase 2)

Implements invention element 2 (state-committed signed record) and the record-level part of
element 5 (independent verification). Code: [`veritrace/record/`](../veritrace/record/),
[`veritrace/pki/`](../veritrace/pki/), [`veritrace/auditor/verifier.py`](../veritrace/auditor/verifier.py).
Demo: `python eval/phase2_demo.py`.

## 1. The record

One record per decision, in a chain.

| Field | Type | Meaning |
|---|---|---|
| `seq` | int ≥ 0 | Position in the chain, starting at 0 |
| `prev_record_hash` | hex SHA-256 | Hash of the previous record's canonical bytes; 64 zeros for `seq` 0 |
| `policy_hash` | hex SHA-256 | Hash of the compiled policy ([policy-language.md](policy-language.md)) |
| `prev_state_digest` | hex SHA-256 | Digest of the monitor state before this event |
| `serialized_prev_state` | JSON object | That state itself (canonical form), so one decision can be re-run alone |
| `event_digest` | hex SHA-256 | Digest of the canonical event (tool call or approval) |
| `verdict` | `ALLOW` / `DENY` / `ESCALATE` | The monitor's decision |
| `next_state_digest` | hex SHA-256 | Digest of the state after this event |
| `timestamp` | int | Milliseconds since the Unix epoch, as claimed by the enforcer |
| `enforcer_cert_id` | hex SHA-256 | Certificate of the signer (an enforcer) |
| `agent_cert_id` | hex SHA-256 | Certificate of the principal that originated the event: an agent for a tool call, an approver for an approval |
| `signature` | hex, 64 bytes | Ed25519 signature by the **enforcer** (never the agent) |

Exactly these twelve fields; any other field, wrong type or non-lower-case hex is rejected
(`record/schema.py`, pydantic strict mode).

```mermaid
flowchart LR
    subgraph R0[record n-1]
      A0[...]
      N0[next_state_digest = S1]
    end
    subgraph R1[record n]
      P1[prev_record_hash = H of record n-1]
      PS[prev_state_digest = S1<br/>serialized_prev_state = state S1]
      E1[event_digest]
      V1[verdict]
      N1[next_state_digest = S2]
      SIG[signature]
    end
    R0 -- hash chain --> P1
    N0 -- state link --> PS
```

## 2. Canonical bytes, hashes and the signature

* **Canonical encoding**: RFC 8785 (JCS) via the `rfc8785` package (`veritrace/canon.py`), tested
  against the RFC's reference vector. Object keys are sorted; there is no whitespace.
* **Digests**: lower-case hex SHA-256 of canonical bytes.
  * `event_digest` = SHA-256(JCS(event)); `prev_state_digest` / `next_state_digest` =
    SHA-256(JCS(state)); `policy_hash` = SHA-256(JCS(compiled policy)).
* **`record_hash`** = SHA-256(JCS(whole record, signature included)). It is the next record's
  `prev_record_hash`, and the value an execution token will bind to (Phase 4).
* **Signature** = Ed25519 over `b"veritrace/record/v1\n" || JCS(record without signature)`.
  The domain prefix means a record signature can never be valid for another message type, and it
  versions the format without adding a field.
* **Timestamps never go backwards**: the recorder uses `max(clock, previous timestamp)`.

The first record has `prev_record_hash` = 64 zeros and starts from the policy's **initial state**.
A chain belongs to exactly one policy: changing the policy starts a new chain.

## 3. Storage (SQLite, WAL)

Table `records(seq PRIMARY KEY, record_hash UNIQUE, record BLOB, event BLOB)`:
`record` holds the canonical record bytes, `event` the canonical event bytes. The event is stored
beside the record because the signed record commits only to `event_digest`; the verifier checks
that the event body hashes to it. `journal_mode=WAL`, `synchronous=FULL`.

* The writer appends inside `BEGIN IMMEDIATE` and refuses any record that does not extend the
  current tip (right `seq` and `prev_record_hash`), so concurrent writers cannot fork the chain.
* SQL triggers refuse UPDATE and DELETE. **This is not the security**: someone with file access can
  drop the triggers. The security is that every such change is detected by the verifier.

## 4. PKI

A local CA (`pki/ca.py`) is a self-signed Ed25519 root. It issues Ed25519 X.509 certificates
for four roles, stored in the subject's Organizational Unit: `enforcer`, `agent`, `tool`
(adapter) and `approver`. `cert_id` = SHA-256 of the certificate's DER bytes.

* Keys load from PEM files under `./keys/` (git-ignored; `*.pem` too). Nothing is hardcoded.
  Optional passphrase. Demo keys: `python -m veritrace.pki init-demo` (or `python -m invoke keys`).
* The verifier trusts one thing, the CA certificate (`pki/trust.py`). A certificate id is accepted
  only if the CA issued it, it has the required role, and it was valid at the record's timestamp.
* Not implemented (prototype): revocation, intermediate CAs, hardware keys. Timestamps are the
  enforcer's claim, not a trusted clock.

## 5. What the verifier checks

`Verifier.verify_record(store, seq)` reads only that record and its predecessor (**O(1)**, tested
by counting reads). `verify_all` runs the same check along the chain and also flags skipped seqs.

| Code | Check | Catches |
|---|---|---|
| `malformed` | Stored bytes are exactly the canonical JSON of a well-formed record | Any byte edit, non-canonical re-encoding, extra or missing fields |
| `hash_column` | Stored hash equals the recomputed hash | Tampered index column |
| `seq`, `seq_gap` | Position is the expected one; no gaps | Reordering, deletion, duplicates |
| `chain` | `prev_record_hash` equals the hash of the predecessor's bytes (or genesis) | Deletion, reordering, editing a neighbour |
| `policy` | `policy_hash` equals the auditor's policy | Wrong or altered policy |
| `enforcer_cert`, `signature` | Trusted enforcer certificate valid at `timestamp`; Ed25519 signature verifies | Wrong key, forged record, wrong role, expired or foreign certificate |
| `agent_cert` | Principal has role `agent` (tool call) or `approver` (approval) | An agent "approving", unknown principals |
| `event` | Event body is canonical and hashes to `event_digest` | Edited or swapped event |
| `state`, `genesis_state` | State loads, hashes to `prev_state_digest`; genesis uses the initial state | Edited state |
| `state_link` | `prev_state_digest` equals the predecessor's `next_state_digest` | State that chain never reached |
| `time` | Timestamp ≥ predecessor's | Clock manipulation |
| `replay` | policy(stored state, event) gives the signed verdict and `next_state_digest` | An enforcer that signs a wrong verdict or state |
| `internal_error` | Any unexpected exception | Fails closed: never a pass |

`replay` is the property that makes a signed record more than a signed claim: even a record with
a perfectly genuine signature is rejected if the policy would not have decided that way.

## 6. Tests (acceptance for Phase 2)

| Requirement | Test |
|---|---|
| Any single-byte change is rejected | `test_any_single_byte_change_is_detected`: every byte of the record, event and hash column of a middle record, with three different bit masks, checked by both `verify_record` and `verify_all` |
| Deleted record | `test_deleted_middle_record_is_detected`, `..._first_record_...` |
| Reordered record | `test_reordered_records_are_detected` |
| Wrong key | own key with the real cert id; untrusted CA; trusted but non-enforcer key; wrong trust anchor |
| Wrong policy hash | `test_wrong_policy_hash_is_detected` |
| Signature covers every field | `test_signature_verifies_and_detects_any_field_change` |
| Recorder fails closed | `test_failed_append_fails_closed_and_leaves_no_gap`, and others in `tests/test_store_recorder.py` |
| Verifier has teeth | A mutation check (verifier's signature check forced to pass) makes the tamper tests fail |

## 7. Known limits (state them honestly in the specification)

* **Tail truncation is not detected by the chain alone.** Deleting the *last* records leaves a valid
  shorter chain. `test_tail_truncation_is_a_known_gap_until_anchoring` pins this. It is closed by
  receipt matching (Phase 6, for executed actions) and Merkle anchoring (Phase 7).
* A **compromised enforcer key** can sign false records that pass every check except `replay`
  against a *different* honest policy copy; key compromise is out of scope (threat model §5).
* Event bodies are stored unsigned; they are bound only through `event_digest`. That is sufficient
  for integrity, but an event can be *deleted* from its row (the verifier then reports it).
* One policy per chain; a policy change needs a new chain (or a signed migration, future work).
