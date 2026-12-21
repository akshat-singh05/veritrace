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

## Planned (see CLAUDE.md for phases)

Records and PKI (Phase 2), gateway and MCP proxy (3), tokens and tool adapter (4), escalation (5),
independent auditor (6), anchoring (7), evaluation (8), dashboard (9).

Dependency rule enforced by `tests/test_boundaries.py`: the auditor may import only `policy`,
`record`, `pki`, `anchor` and `canon`; never `gateway`, `adapter`, `escalation` or `dashboard`.
