# Execution tokens and receipts (Phase 4)

Invention element 3: a tool runs only on a single-use token bound to a signed audit record, and
answers with a signed receipt that points back to that record. Code:
`veritrace/record/capability.py` (formats), `veritrace/gateway/tokens.py` (issue),
`veritrace/adapter/` (check, execute, receipt).

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Gateway (enforcer key)
    participant D as Record store
    participant T as Tool adapter (tool key)
    participant S as Adapter store
    A->>G: tools/call(tool, args)
    G->>D: decide, sign record, append
    alt verdict ALLOW
        G->>T: tools/call(tool, args) + token in _meta
        T->>T: check signer, signature, audience, expiry, tool, args digest
        T->>S: claim (record_hash, nonce), atomic and durable
        T->>T: run the tool
        T->>S: append signed receipt
        T-->>G: result + receipt in _meta
        G-->>A: result
    else DENY or ESCALATE
        G-->>A: error, no token exists
    end
```

## Token (signed by the enforcer)

`seq`, `record_hash`, `next_state_digest`, `tool`, `args_digest` (SHA-256 of the JCS form of the
**raw** arguments), `nonce` (128 random bits), `audience` (certificate id of the one adapter that
may honour it), `issued_at`, `expires_at` (30 s by default, the adapter refuses more than 5 min),
`enforcer_cert_id`, `signature`.

## Receipt (signed by the tool adapter)

`seq`, `record_hash`, `tool`, `args_digest`, `event_digest` (recomputed by the adapter from the
arguments it received, so the auditor can compare it with the record without the raw arguments),
`nonce`, `status` (`ok` or `error`), `result_digest`, `timestamp`, `adapter_cert_id`, `signature`.

Signing domains are `veritrace/token/v1\n` and `veritrace/receipt/v1\n`, so no signature can be
moved between message types.

## Refusals

| Code | Meaning |
|---|---|
| `no_token` | Direct call to the tool without going through the gateway |
| `malformed_token`, `bad_signature`, `untrusted_signer` | Forged, altered, or not signed by an enforcer |
| `wrong_audience`, `expired`, `not_yet_valid`, `ttl_too_long` | Used at the wrong place or time |
| `wrong_tool`, `wrong_arguments` | Token moved to a different action (the token is not consumed) |
| `replay` | Nonce or record already used (survives restarts) |
| `unknown_tool`, `adapter_error` | Fail closed |

## Guarantees and limits

* **At most once.** The claim is durable before the tool runs, so a record causes at most one
  execution. If the adapter dies between claim and receipt, the auditor sees an ALLOW record with
  no receipt: the outcome is unknown and the token cannot be reused.
* **The tool must be behind the adapter.** A tool that can also be reached some other way is not
  protected. In `adapter/mcp_server.py` the real tools live inside the adapter process.
* **A dishonest adapter** can execute without a receipt; that is outside what tokens can prevent.
* Tokens travel in MCP `_meta`. The prototype has no TLS; a network deployment needs it.
* Integer arguments beyond 2^53-1 cannot be canonicalised exactly, so such calls are blocked when
  tokens are in use.

Tests: `tests/test_adapter.py`.
