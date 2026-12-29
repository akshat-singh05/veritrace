# Independent auditor (Phase 6)

Invention element 5. The auditor needs the CA and public certificates, the policy file, the logs
and the anchor file. It imports no enforcement code (`tests/test_boundaries.py` enforces this).

| Command | What it checks |
|---|---|
| `verify-all` | Every record: canonical bytes, signature, hash chain, replay of the decision from the stored previous state, approvals. |
| `verify-record <seq>` | One record, reading only it and its predecessor: O(1) in the log length. |
| `spot-check --sample N --seed S` | `N` records chosen reproducibly. Probabilistic. |
| `match-receipts` | Receipts without records, allowed calls without receipts, duplicates, receipts for calls that were not allowed, mismatched tool or arguments, bad receipt signatures. |
| `verify-anchors` | Anchored records are all present and unchanged ([anchoring.md](anchoring.md)). |
| `prove <seq>` | Prints an inclusion proof. |

Exit code: 0 clean, 1 findings, 2 the audit could not be run.

```powershell
python -m veritrace.auditor verify-all --db records.db --policy policies/email/no_exfiltration.policy --keys keys
```

```mermaid
flowchart TD
    A[Record i and its predecessor] --> B{Canonical, signed by the enforcer, chained?}
    B -- no --> F[Finding]
    B -- yes --> C{State digest matches the carried previous state?}
    C -- no --> F
    C -- yes --> D["Recompute δ(previous state, event)"]
    D --> E{Verdict and next state equal the signed ones?}
    E -- no --> F
    E -- yes --> G[Record verified]
```

## Run the three checks together

No single command sees everything. A receipt catches what the chain cannot (a tool run with no
record); the chain catches what receipts cannot (an edited DENY record); the anchor catches the
removal of the newest records. Measured detection by command is in
[evaluation.md](evaluation.md).

## Limits

* `match-receipts` trusts the adapter to issue receipts. A dishonest adapter is out of scope.
* A tool reached around the adapter leaves no trace in any log.
* A spot check can miss a tampered record; the chance is given in `evaluation.md`.
* `match-receipts` does not check record signatures; run `verify-all` with it.

Tests: `tests/test_auditor_cli.py`, `tests/test_verifier_tamper.py`, `tests/test_escalation.py`.
