# Architecture

Status: grows phase by phase. Trust boundaries are in [threat-model.md](threat-model.md).

## Implemented so far

### Phase 1: temporal monitor (element 1)

```mermaid
flowchart TD
    T[policy text] --> P[parser.py<br/>tokens + syntax tree]
    P --> C[compiler.py<br/>validate, expand macros,<br/>number state slots, hash]
    C --> POL[(Policy<br/>policy_hash)]
    EV[Event<br/>events.py] --> M
    ST0[(MonitorState<br/>prev)] --> M
    POL --> M[monitor.py<br/>step = delta]
    M --> DEC[Decision<br/>ALLOW / DENY / ESCALATE]
    M --> ST1[(MonitorState<br/>next)]
    R[rel.py<br/>finite/cofinite sets] -. state of each<br/>temporal operator .-> M
    CJ[canon.py<br/>RFC 8785 + SHA-256] -. event_digest,<br/>state digests,<br/>policy_hash .-> M
```

Details, bounds and the testing argument: [policy-language.md](policy-language.md).

### Phase 2: state-committed record, PKI, verifier (elements 2 and 5)

`pki/` issues and checks identities; `record/` defines, signs and stores the chain; `auditor/verifier.py`
re-checks records independently. Full format and the table of checks: [record-format.md](record-format.md).
Demo: `python eval/phase2_demo.py`.

```mermaid
flowchart LR
    EV[event + agent cert id] --> MON[Monitor.step<br/>prev_state, event]
    MON --> REC[Recorder<br/>sign with enforcer key]
    REC --> DB[(append-only SQLite)]
    DB --> VER[Verifier<br/>chain, signature, replay]
    CA[CA certificate] --> VER
    POL[policy] --> MON
    POL --> VER
```

The recorder and the verifier share only the schema, the signing check and the pure transition
function; the verifier never imports the recorder.

### Phase 3: interceptor and MCP proxy (enforcement point of elements 1 and 2)

`gateway/` decides every tool call before any effect: monitor step, signed record, durable
append, and only then (on ALLOW) the call to the real tool. Any failure blocks the call. Details,
failure table and limits: [gateway.md](gateway.md). Demo: `python eval/phase3_demo.py`.

### Phase 4: execution-bound tokens, tool adapter, receipts (element 3)

A stored ALLOW yields a signed single-use token; the tool adapter runs the call only on a valid
token and signs a receipt. Protocol and refusal codes: [token-protocol.md](token-protocol.md).

### Phase 5: escalation and signed approvals (element 4)

ESCALATE parks a request; an approver signs it; the approval enters the monitor as a recorded
event that grants exactly that call once. See [escalation.md](escalation.md).

### Phase 6: independent auditor (element 5)

`verify-all`, `verify-record`, `spot-check` and `match-receipts`, importing no enforcement code.
See [auditor.md](auditor.md).

### Phase 7: anchoring (element 5)

Signed Merkle roots over batches of record hashes in a separate append-only log, with inclusion
proofs. See [anchoring.md](anchoring.md).

### Phase 9: dashboard and demo

A FastAPI page over the real components with a scripted agent. See [dashboard.md](dashboard.md).

## Planned (see CLAUDE.md for phases)

Records and PKI (Phase 2), gateway and MCP proxy (3), tokens and tool adapter (4), escalation (5),
independent auditor (6), anchoring (7), evaluation (8), dashboard (9).

Dependency rule enforced by `tests/test_boundaries.py`: the auditor may import only `policy`,
`record`, `pki`, `anchor` and `canon`; never `gateway`, `adapter`, `escalation` or `dashboard`.
