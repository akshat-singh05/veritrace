# Escalation and signed approvals (Phase 5)

Invention element 4: a human approval is a signed, state-advancing input to the monitor.

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Gateway
    participant Q as Approval queue
    participant H as Approver (own key)
    participant L as Signed log
    A->>G: call
    G->>L: record ESCALATE
    G->>Q: request (tool, arguments, record hash, call digest)
    G-->>A: blocked, request id
    H->>Q: read, sign approval
    A->>G: the same call again
    G->>G: check approval signature, expiry, request match
    G->>L: record approval event (signed approval stored beside it)
    G->>L: record the call: ALLOW, reason "approved", grant used up
```

```powershell
python -m veritrace.escalation list --db approvals.db
```

```powershell
python -m veritrace.escalation approve <id> --db approvals.db --keys keys --approver approver-1
```

Run the proxy with `--approvals approvals.db`.

## Rules

* A **call approval** grants one call (same tool and mapped arguments), once. A different call
  stays ESCALATE.
* A grant only turns ESCALATE into ALLOW. **It never overrides DENY.**
* Outstanding grants are part of the monitor state, so they are committed in every record, and
  are bounded by the policy's `LIMIT`.
* A **standing approval** (no request) only supplies facts for `ONCE(approval(...))` conditions.
* The approval is marked applied before it is recorded: a crash loses it (fail closed).

## What the auditor checks

The signed approval is stored beside the chain. An approval record without it, signed by someone
other than the recorded approver, or saying something different from what was signed, is an
`approval` finding, so an enforcer cannot invent approvals. A call approval must answer an earlier
ESCALATE record of that call (`approval_request`) and appear once (`approval_reuse`).
`auditor/links.py` lists approval record, ESCALATE record and unlocked action.

## Limits

A signed approval expires (5 minutes by default) if it is not applied in time, but once applied
the grant stays in the monitor state until the call is made: the monitor has no clock.
The approver sees the mapped arguments; a list or object over 1024 characters appears only as its
digest. Approval requires the agent to retry the call. The queue itself is not evidence.

Tests: `tests/test_escalation.py`.
