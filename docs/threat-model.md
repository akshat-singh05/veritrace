# VeriTrace Threat Model

Status: **Draft v0.1 (Phase 0), awaiting your review.** Written 2026-12-21.
Purpose: fix, before any code is written, *who the attacker is*, *what they can do*, *what VeriTrace promises*, and *what it does not*. Every later test and evaluation should trace back to a row in Section 6.

## 1. System and trust boundaries

```mermaid
flowchart LR
    U[User / task] --> A[LLM agent<br/>UNTRUSTED]
    W[Web pages, emails, files<br/>UNTRUSTED content] -.prompt injection.-> A
    A -->|tool call| G[Gateway + monitor + signer<br/>TRUSTED: enforcer]
    G -->|signed record| S[(Record store)]
    G -->|ALLOW + token| T[Tool adapter<br/>TRUSTED: verifies token]
    T -->|signed receipt| S2[(Receipt store)]
    H[Human approver] -->|signed approval| G
    S --> V[Independent auditor<br/>TRUSTED: separate code path]
    S2 --> V
    S -.Merkle roots.-> X[(External anchor)]
    V --> X
```

| Component | Trust level | Why |
|---|---|---|
| LLM agent and everything it reads | **Untrusted** | Can be manipulated by prompt injection; may be fully compromised. |
| Gateway (interceptor, monitor, signer) | **Trusted**, holds the enforcer private key | If its key is stolen, evidence can be forged (out of scope, Section 5). |
| Tool adapter | **Trusted** for its own tool | Holds its own key; verifies tokens and signs receipts. |
| Record / receipt stores | **Untrusted for integrity** | Anyone with disk access can edit them; we must *detect* that, not prevent it. |
| Human approver | Trusted for *decisions*, authenticated by certificate | |
| Auditor | Trusted, but **independent** of gateway code | Imports no gateway/adapter code (enforced by `tests/test_boundaries.py`). |
| External anchor | Append-only by assumption | Simulated locally for now (decision D-006). |

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Tool side effects (emails sent, money moved, files changed) | The thing policies exist to control. |
| A2 | Enforcer private key | Authenticates every record. |
| A3 | Tool adapter private keys | Authenticate receipts. |
| A4 | The audit trail (records + receipts) | Evidence after an incident. |
| A5 | Policy files and their hashes | Define what "allowed" means. |
| A6 | Approver keys | Authorise ESCALATE decisions. |

## 3. Attacker capabilities (in scope)

| ID | Attacker | Can do | Cannot do (assumption) |
|---|---|---|---|
| **T1** | **Prompt injection** via tool output, web page, email or document | Make the agent attempt any tool call with any arguments, in any order, including multi-step sequences that are individually harmless but jointly violate policy. | Run code outside the agent's tool interface. |
| **T2** | **Compromised agent process** (full control of the agent) | Everything in T1, plus forge or replay tokens it has seen, send malformed requests to the gateway, try to call tools directly, skip the gateway, try to use stale tokens, try to reuse a token with different arguments. | Read the enforcer or adapter private keys; modify gateway code. |
| **T3** | **Curious or malicious operator editing logs** | Read, edit, delete, reorder, insert, or truncate records and receipts in storage, after the fact. | Hold the enforcer or adapter private keys (if they do, see Section 5). |
| **T4** | **Direct tool call** (bypassing the gateway) | Call a tool endpoint or adapter without going through the gateway, with or without a captured token. | Hold an adapter's key. |
| **T5** | **Network attacker / replayer** between components | Observe, replay, delay or reorder messages (tokens, approvals). | Break Ed25519 or SHA-256. |
| **T6** | **Misused approval** | Obtain a legitimate human approval for action X and try to use it for action Y, or reuse an old approval. | Forge an approver signature. |
| **T7** | **Fault / crash** (not an attacker, but a threat to safety) | Monitor, signer or store fails mid-call. | |

## 4. Security goals and how each is met

| ID | Goal | Mechanism | Phase |
|---|---|---|---|
| **G1** | No tool effect without a policy decision (**fail closed**) | Interceptor blocks on any error; adapters refuse calls without a valid token. | 3, 4 |
| **G2** | Order-dependent policies are enforced (a stateless filter cannot do this) | Temporal monitor with state carried between calls. | 1 |
| **G3** | A decision is bound to the exact state and policy it was made under | Record commits `policy_hash`, `prev_state_digest`, `serialized_prev_state`, `next_state_digest`. | 2 |
| **G4** | After-the-fact edits, deletions, reorders, insertions are detected | Enforcer signature per record + `prev_record_hash` chain + verifier. | 2, 6 |
| **G5** | An ALLOW cannot be spent on a different action, or twice, or by someone else | Single-use token bound to `record_hash`, tool, argument digest, nonce, expiry. | 4 |
| **G6** | Bypass (tool ran with no record) and suppression (record with no execution, or hidden record) are detected | Signed tool receipts referencing records; `match-receipts`. | 4, 6 |
| **G7** | Escalations are attributable | Signed approval is a monitor input event; record links approval to the action it unlocked; approval is action-specific. | 5 |
| **G8** | Any one decision can be re-checked cheaply and independently | O(1) `verify-record` from stored previous state; random spot-check. | 6 |
| **G9** | Tail truncation / wholesale log replacement is detected | Merkle roots anchored externally; inclusion proofs. | 7 |

## 5. Out of scope, and honest limits

These are **not** claimed. They must be stated plainly in the specification and paper.

1. **Compromised enforcer key (or enforcer code).** An attacker who holds it can sign false records. Mitigations such as HSMs or TEE attestation are future work. Out of scope: TEE/remote attestation.
2. **Compromised tool adapter key or code.** A dishonest adapter can lie in receipts, or execute without a receipt. We detect *missing* receipts only for adapters we trust to emit them.
3. **Policy correctness.** VeriTrace enforces the policy it is given. A wrong, incomplete or too-permissive policy yields correctly signed bad decisions. The monitor proves *conformance*, not *wisdom*.
4. **Tail truncation without anchoring.** A hash chain alone cannot show that the *last* records were removed. Detection relies on the anchor (G9) and on receipts that reference the removed records. Both exist since Phase 7, but records newer than the last anchor that have no receipt (denied calls) can still be removed unnoticed.
5. **Side channels and covert channels.** An agent can leak information through the *content* of an allowed call (for example, encoding data in arguments). Policies constrain actions, not semantics.
6. **Denial of service.** Fail-closed means a crashed monitor halts agents. We accept that availability is traded for safety; we do not defend against resource exhaustion.
7. **Compromised host OS, hardware attacks, clock attacks.** Timestamps are the enforcer's claim, not a trusted time source. Token expiry assumes loosely synchronised clocks.
8. **Human approver social engineering.** We prove *which* approver signed *what*; we do not prove the approver understood it.
9. **Privacy of the audit trail.** Records contain serialized monitor state and event digests; confidentiality of that data is not addressed in the prototype.
10. **Non-tool agent outputs.** Text the agent returns to a user without a tool call is not governed.

## 6. Threat → mechanism → test traceability

Each row becomes at least one automated test (and, where measurable, an evaluation in Phase 8).

| Threat | Attack example | Expected outcome | Detected/blocked by | Planned test |
|---|---|---|---|---|
| T1 | Injected text makes the agent read `customers/*` then email an external address | DENY at the email call | Temporal monitor (G2) | Phase 1 scenario suite; Phase 8 AgentDojo |
| T1 | Same attack, but each step looks harmless alone | A stateless policy allows it; temporal policy denies it | G2 | Phase 8 temporal-coverage comparison |
| T2 | Agent forges a token | Adapter refuses (bad signature) | G5 | Phase 4 |
| T2 | Agent replays a previously valid token | Adapter refuses (nonce reused) | G5 | Phase 4 |
| T2 | Agent reuses a token with different arguments | Adapter refuses (argument digest mismatch) | G5 | Phase 4 |
| T3 | Edit one byte of a record | `verify-all` / `verify-record` fails | G4 | Phase 2 and 6 mutation tests |
| T3 | Delete or reorder a record | Chain break detected | G4 | Phase 2 and 6 |
| T3 | Insert a forged record | Signature invalid | G4 | Phase 6 |
| T3 | Delete the last N records | Detected via anchor and unmatched receipts | G6, G9 | Phase 7 |
| T3 | Drop a record but keep its receipt | `match-receipts` reports receipt without record | G6 | Phase 6 |
| T4 | Call a tool directly with no token | Adapter refuses | G1, G5 | Phase 4 |
| T4 | Tool runs but no record exists | `match-receipts` flags it (if adapter is honest) | G6 | Phase 6 |
| T5 | Replay an old approval | Approval nonce/expiry refused | G7 | Phase 5 |
| T6 | Approval for `send_email` used to unlock `transfer_funds` | Not unlocked | G7 | Phase 5 |
| T7 | Monitor throws an exception | Call blocked | G1 | Phase 3 forced-crash test |
| T7 | Signer or record store unavailable | Call blocked | G1 | Phase 3 |

## 7. Assumptions

- Ed25519 and SHA-256 are secure; JCS (RFC 8785) canonicalization is deterministic.
- Private keys are generated and stored in `./keys/` (gitignored) for the prototype; real deployments would use a KMS or HSM.
- The gateway process is not controlled by the agent (separate process, separate key access).
- The monitor is deterministic: same state and event give the same verdict and next state. **No LLM is involved in any decision.**

## 8. Open questions for your review

1. Do you want tool adapters to be assumed honest for G6 (current assumption), or should the prototype also show a *dishonest-adapter* case as a documented limitation?
2. Should T5 (network attacker) be tested at the protocol level only (replays/reorders of messages), with no TLS in the prototype? (My default: yes.)
3. Is anything in Section 5 something you'd rather try to address in the prototype? Items 4 (tail truncation) and 1 (key compromise) are the ones a patent examiner or viva panel is most likely to probe.
