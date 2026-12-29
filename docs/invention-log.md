# Invention Log

Dated record of design decisions: the problem each solves, alternatives considered, and who originated it. This supports the patent specification and the inventorship determination.

**Origin field.** `User` = specified by the project owner in the master prompt. `Assistant-proposed, awaiting user review` = proposed by Claude Code, not yet reviewed by the owner (update to `Assistant-proposed, user-approved` once confirmed). Under Indian patent law, inventors are the persons who conceived the inventive concept; Claude's role should be recorded accurately so the registered patent agent can judge inventorship. This is a record, not legal advice.

## Format

`ID · Date · Origin · Status` → Decision → Problem → Alternatives → Consequence

---

## D-001 · 2026-12-21 · User · Accepted
**Decision.** The invention is the combination of five elements: bounded serializable temporal monitor; state-committed signed record; execution-bound single-use token with signed receipt; escalation as a state-advancing signed event; independent O(1) / spot-check / receipt-matching verification (CLAUDE.md Section 3).
**Problem.** Existing work has interceptors, temporal enforcement, signed logs and delegation tokens separately (CLAUDE.md Section 2), but not a record that lets a third party recompute a single decision from stored state, bound to what actually executed.
**Alternatives.** Claim any single element alone (rejected: each is prior art).
**Consequence.** Every feature and every evaluation must map to one of the five elements.

## D-002 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Python 3.12 for development (CI also tests 3.11 and Linux and Windows). `pyproject.toml` with hatchling, `ruff` (lint and format), `mypy --strict` on `veritrace/`, `pytest`, `invoke` as the cross-platform task runner (`tasks.py`).
**Problem.** The project must run on Windows PowerShell and Linux with no shell-specific scripts.
**Alternatives.** `make` (not on stock Windows); PowerShell scripts (not portable); Python 3.14 (installed locally but newer than some dependencies support).
**Consequence.** One command set (`python -m invoke check`) works everywhere.

## D-003 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The auditor may import only `policy` (the pure transition function), `record`, `pki` and `anchor`. It must not import `gateway`, `adapter`, `escalation` or `dashboard`. Token and receipt *schemas* live in `record/`, not `adapter/`, so the auditor can parse receipts without importing enforcement code. Enforced by `tests/test_boundaries.py` using AST inspection.
**Problem.** If verification shared code with enforcement, one bug or backdoor could hide itself from both (element 5 would not be independent).
**Alternatives.** A separate repo or distribution for the auditor (stronger, but heavier for a semester project; can be done later); relying on code review alone (not enforceable).
**Consequence.** The `policy` package must stay pure (no I/O), because the auditor re-executes it. This is consistent with D-001 element 1.

## D-004 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Use the `rfc8785` Python package (Apache-2.0) for JSON Canonicalization Scheme output, for everything that is hashed or signed.
**Problem.** Hashes and signatures must be reproducible byte-for-byte across machines and languages.
**Alternatives.** `json.dumps(sort_keys=True)` (not RFC 8785 compliant for floats and Unicode); implementing JCS ourselves (more code to defend, more risk).
**Consequence.** Phase 2 will additionally avoid floats in signed structures where possible, and test against the RFC 8785 test vectors.

## D-005 · 2026-12-21 · User (stack) / Assistant (flag) · Accepted, flagged
**Decision.** `hypothesis` (property-based testing) is requested in the stack. Its licence is **MPL-2.0**, which is not on the permitted list (MIT, Apache-2.0, BSD) although it is not GPL/AGPL.
**Problem.** Rule 6 requires a flag before adding non-permissive dependencies.
**Mitigation.** It is a development/test-only dependency, listed under `[project.optional-dependencies].dev`, never imported by shipped code, and not redistributed with the product. MPL-2.0 is file-level copyleft and applies only if we modify Hypothesis's own files.
**Alternatives.** Drop it and write randomised tests with `random` (weaker shrinking and coverage); use `pytest` parametrisation only.
**Status.** Kept, per your stack choice. Change it if your IPR cell prefers zero MPL dependencies.

## D-006 · 2026-12-21 · User · Accepted
**Decision.** Phase 7 anchors Merkle roots to a **local append-only log only**. No public testnet (Polygon Amoy or Sepolia) until after the provisional specification is filed. The anchor will sit behind an interface so a testnet backend can be added later.
**Problem.** A public blockchain transaction is permanent and public; even a hash could be argued to start a disclosure timeline or reveal the design.
**Alternatives.** Testnet from the start (rejected for disclosure risk).

## D-007 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Private GitHub repository. Local working copy is under OneDrive (the folder you chose).
**Risks recorded.** (a) OneDrive can sync and occasionally corrupt `.git` folders; (b) `./keys/` would be uploaded to OneDrive cloud even though git ignores it. Mitigation: only **demo** keys are ever generated (never real keys); consider moving the repo outside OneDrive or excluding `keys/` from sync.

## D-008 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Phase 0 CI runs on {ubuntu, windows} × {Python 3.11, 3.12}: ruff lint, ruff format check, mypy strict, pytest with coverage. The "empty" suite contains only smoke and boundary tests (imports, docstrings, auditor import rule), not behaviour tests.
**Problem.** Acceptance asks for green CI on an empty suite; pytest exits non-zero on zero tests.
**Consequence.** The 85% coverage threshold (on `policy/`, `record/`, `adapter/`, `auditor/`) will be switched on as each package gets real code, not now.

---

## Phase 1 entries (2026-12-21)

## D-009 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Parameterised temporal state is stored per temporal operator as a **finite or cofinite set** of parameter values (`policy/rel.py`). Each outermost temporal formula may mention at most one rule variable (bound by the rule's trigger). Parameter-free operators use the same type, where the set is ALL or NONE.
**Problem.** Policies such as "a payee must have been approved before money goes to it" need per-value memory, but the state must stay small, canonical and exactly serializable so that a record can carry it (element 2) and an auditor can reload it (element 5).
**Alternatives.** (a) Full relational monitoring over many variables (as in general first-order temporal monitors): expressive but the state can grow without bound and needs joins. (b) Bloom filters or hashing of values: constant size but approximate, so a DENY rule could be silently missed. (c) No parameters: cannot express per-recipient or per-payee approvals.
**Consequence.** Exact semantics (checked against a naive evaluator by property tests), closed under AND/OR/NOT, bounded by `LIMIT`. Cost: policies relating two parameters across time are not expressible (documented limit).

## D-010 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** "Attempt semantics": every event advances monitor state regardless of its verdict.
**Problem.** The next state must be computed and committed in the record at decision time, before the tool runs, and a tool may still fail afterwards.
**Alternatives.** Advance state only for events that actually executed (would need the receipt to feed back into the monitor; breaks the one-record-one-state-transition structure and lets a denied probe leave no trace).
**Consequence.** A denied read still counts as a read attempt for later `ONCE(read_file(...))` rules: conservative for safety policies.

## D-011 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** At the state bound (`LIMIT` values per set, 256 characters per stored value) the monitor **fails closed**: verdict DENY, reason `state_bound`, state unchanged.
**Problem.** State must be bounded, but any silent loss of information can turn a missed DENY into an unsafe ALLOW.
**Alternatives.** (a) Evict oldest values (LRU): unsound for `ONCE` under a DENY rule. (b) Saturate to "true for every value": unsound under negation, and the polarity depends on where the operator sits. (c) Grow without bound: breaks the bounded-state claim.
**Consequence.** Deterministic and auditable; the cost is availability (an agent that exhausts a set is blocked on events that would add values). `Policy.max_state_bytes()` gives a checked upper bound on serialized state.

## D-012 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** `approval` is a reserved event kind. A tool call cannot be named `approval`; approval events always receive verdict ALLOW (they advance state, they are not actions); a rule cannot use `approval` as its trigger. Rules read approvals through `ONCE(approval(...))` and the like.
**Problem.** Element 4 needs an approval to be an input event to the monitor, and an agent must not be able to forge one by calling a tool of that name.
**Alternatives.** Treat approvals as ordinary tool calls (forgeable); a separate approval table outside the monitor (then the record could not show which approval unlocked which action).
**Consequence.** Phase 5 only has to authenticate the approver's signature before creating the event; the monitor semantics are already fixed and tested.

## D-013 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** `policy_hash` is the SHA-256 of the JCS encoding of the **compiled** policy (rules in order, verdicts, default, limit, state layout), not of the source text. Comments, whitespace, macro names and set-member order do not change it; any semantic change does.
**Problem.** The record commits to the policy it was decided under; hashing source text would let two equivalent policies look different, and would leave macro expansion out of what is committed.
**Alternatives.** Hash the source file (simple, but sensitive to formatting and hides what macros expanded to).

## D-014 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Event argument values are strings and integers only (integers within +/- 2^53-1). No floats, booleans, lists or nested objects. Comparisons are type-strict.
**Problem.** Hashes and signatures must reproduce byte-for-byte across languages; `True == 1` and float formatting both break that.
**Alternatives.** Allow floats and booleans (JCS can encode floats, but implementations differ at the edges); allow nested JSON (complicates matching and state bounds).
**Consequence.** Money is passed as integer minor units; the gateway (Phase 3) flattens or digests richer arguments.

## D-015 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Verification of the monitor uses an independent **reference evaluator** in the tests that re-reads the whole trace at every step and applies the textbook definition of each operator. Hypothesis generates random policies and traces and requires identical decisions from both.
**Problem.** Incremental monitors are easy to get subtly wrong; the patent's technical effect depends on the state really being a sufficient summary of the history.
**Consequence.** The "next state is a sufficient statistic" claim has a direct, re-runnable test (`tests/test_policy_properties.py`).

## D-016 · 2026-12-21 · Assistant default, awaiting user review · Provisional
**Decision.** The three open questions in `docs/threat-model.md` Section 8 were not answered before Phase 1, so these defaults apply until you say otherwise: (1) tool adapters are assumed honest for receipt matching, with a dishonest-adapter case documented as a limit; (2) replay and reorder attacks are tested at protocol level only, with no TLS in the prototype; (3) tail truncation and key compromise stay documented limits (tail truncation is addressed by anchoring in Phase 7).

## D-017 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The enforcer signs `b"veritrace/record/v1\n" || JCS(record without signature)` with Ed25519. `record_hash` is SHA-256 of the JCS bytes of the *signed* record, so the next record's `prev_record_hash` also commits to the signature.
**Problem.** A signature must not be reusable as a signature over some other message type (domain separation), and the chain must bind to the exact signed artefact so that a re-signed record is a different chain link.
**Alternatives.** Sign the bare canonical bytes (no domain separation); hash only the unsigned fields for the chain (a re-signed record would keep its link); a separate envelope format (extra fields to define and verify).

## D-018 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Every record embeds the monitor state it started from (`serialized_prev_state`) as a JSON object, and the verifier checks it hashes to `prev_state_digest` and equals the predecessor's `next_state_digest`. The event body is stored beside the record (not inside it) and bound by `event_digest`.
**Problem.** Element 5 needs any single decision to be re-checked without replaying the history: the verifier needs the input state, the event and the policy only. The event body is kept out of the signed record so its size does not enter the chain.
**Alternatives.** Store only digests (the auditor must replay from genesis: O(n)); put the event body inside the record (larger signed object, no benefit to integrity since the digest binds it).
**Consequence.** Records grow by the size of the bounded state (documented bound in `docs/policy-language.md`). This is the cost of O(1) verification and is measured in Phase 8.

## D-019 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The verifier re-runs the policy's transition function on (stored previous state, event) and rejects the record if the verdict or `next_state_digest` differs from what the enforcer signed (`replay` finding).
**Problem.** A signed record only proves who signed it. A buggy or malicious enforcer could sign a wrong verdict with a genuine key; the signature check alone would pass it.
**Alternatives.** Signature and hash-chain checks only (what most signed-log designs do); trust-but-spot-check by a second monitor at runtime (extra runtime cost).
**Consequence.** This is the technical difference between "a signed log" and "a verifiable decision", and is tested by `test_genuinely_signed_but_wrong_verdict_is_caught_by_replay`.

## D-020 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** One policy per chain (`policy_hash` must be the same throughout and equal the auditor's policy). A policy change starts a new chain.
**Problem.** Mixing policies in one chain would make `prev_state` meaningless (state layouts differ) and weaken the O(1) check.
**Alternatives.** Signed policy-migration records (future work, noted as a possible dependent claim).

## D-021 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** PKI: a local Ed25519 root CA issues Ed25519 X.509 leaf certificates; the role (enforcer, agent, tool, approver) is stored in the subject OU; `cert_id` is SHA-256 of the DER. The verifier trusts only the CA certificate and checks role and validity window at the record's timestamp. No revocation, no intermediate CAs.
**Problem.** The record needs identities that an independent party can check against one trust anchor, and a role check so an agent certificate can never act as an enforcer or approver.
**Alternatives.** Bare public keys in a registry (no roles or validity); full CA hierarchy with revocation (out of scope for a prototype; listed as a limit).

## D-022 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The record store is append-only SQLite (WAL, `synchronous=FULL`) with `BEGIN IMMEDIATE` appends that must extend the current tip, plus UPDATE/DELETE triggers. The triggers are a safety net only; the security claim rests on the verifier detecting every change.
**Problem.** Concurrent writers must not fork the chain; but an operator with file access can always edit the file.
**Alternatives.** Rely on the triggers (would be a false guarantee); a server database (adds deployment weight).

## D-023 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The verifier lives in `auditor/` and the recorder in `record/recorder.py`. The auditor may import the record schema, signing check, store reader, PKI trust store and the pure policy transition function, but not the recorder; `tests/test_boundaries.py` enforces this by AST inspection.
**Problem.** If verification reused the writer's code path, one bug could be present in both and go unnoticed.
**Alternatives.** A single module for write and verify (smaller, but not independent).

## D-024 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted (documented gap)
**Decision.** Tail truncation (deleting the last records) is not detected by the chain alone. A test pins this behaviour so it cannot be silently claimed as solved.
**Problem.** A hash chain only links backwards. A shorter valid chain is indistinguishable from a chain that stopped there.
**Mitigation.** Receipt matching (Phase 6, for executed actions) and Merkle roots anchored outside the store (Phase 7).

## D-025 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The gateway maps real tool arguments onto the monitor's string/integer alphabet deterministically: booleans to `"true"`/`"false"`, null to `"null"`, floats and small lists/objects to their RFC 8785 text, large ones to `"sha256:<digest>"`, oversized integers to decimal strings. NaN, infinities, unknown types and more than 64 arguments are refused (call blocked).
**Problem.** D-014 limits event values to strings and integers so hashes reproduce across languages, but agent frameworks pass richer values.
**Alternatives.** Reject every non-string/int argument (breaks ordinary tools); put raw JSON in the event (loses canonical, comparable values and the bounded-state guarantee).
**Consequence.** The mapping is many-to-one; it cannot turn a dangerous call into a safe one because policy and record use the same mapped value. Phase 4 should additionally bind the token to a digest of the raw arguments.

## D-026 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Order of events at the gateway is: decide, sign and durably store the record, and only then (if ALLOW) forward the call. `Interceptor.decide` never raises and returns `allowed=True` only for a stored ALLOW. An enforcement failure writes no record, blocks the call, is logged and counted. Block messages to the agent never contain internal error text.
**Problem.** The patent's technical effect is that no effect happens without a prior verifiable decision. If forwarding could precede recording, a crash between the two would leave an unrecorded action.
**Alternatives.** Forward first and record afterwards (fails open on a crash); record a "failure" record when enforcement breaks (an enforcer that cannot sign or store cannot produce evidence anyway).

## D-027 · 2026-12-21 · Assistant-proposed, awaiting user review · Resolved by the user: langchain-core allowed as a dev dependency
**Decision.** `mcp` (MIT) is added as the `proxy` extra and as a dev dependency; its transitive dependencies were checked and are MIT, BSD, Apache-2.0 or PSF (`pywin32` and `typing-extensions` are PSF-licensed, which is permissive). `langchain-core` (MIT) is **not** added as a dependency: it pulls in `certifi` and `meteorjson`, both MPL-2.0 (weak copyleft, not on the permitted list). The LangChain hook imports it lazily and its test runs only where it is installed.
**Problem.** Rule 6 says to flag anything non-permissive before adding it. The user asked for a hook for LangChain or the OpenAI Agents SDK, and a hook needs the real framework to be tested honestly.
**Alternatives.** Add `langchain-core` as a dev dependency (MPL-2.0 is file-level copyleft, dev-only and never shipped, the same position as `hypothesis` in D-005; would make CI run the test); implement the hook for the OpenAI Agents SDK instead (not checked); ship only the framework-neutral `guard_callable`.
**Needs the user.** Say whether `langchain-core` may become a dev dependency (CI then tests the hook), as was accepted for `hypothesis`.

## D-028 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** One proxy process serves one agent identity, fixed at launch with `--agent`. The upstream tool server is started with a safe default environment plus only the variables named by `--env`.
**Problem.** MCP does not authenticate the agent to the proxy, so the record's `agent_cert_id` is as trustworthy as the launch configuration. Passing the proxy's whole environment to tools would leak key paths and API keys to them.
**Alternatives.** Let the agent claim its identity per call (forgeable); inherit the whole environment (leaks).
**Consequence.** Multi-agent and delegation (a dependent claim) need per-agent proxies or authenticated sessions; noted for Phase 4 and later.

## D-029 · 2026-12-21 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The recorder converts *any* exception during decide, sign or append into `RecorderError` (previously only a listed set of error types), leaving its in-memory state unchanged.
**Problem.** A bug or an unexpected error type in the monitor would otherwise escape as a different exception; fail-closed behaviour should not depend on the type of the failure.
**Alternatives.** Catch only expected errors (an unexpected one would still be caught by the interceptor, but the recorder's contract would be weaker).

**Resolution (user, 2026-12-21).** The user approved adding `langchain-core` as a **dev/test-only** dependency, on the same footing as `hypothesis` (D-005): MPL-2.0 transitive packages (`certifi`, `meteorjson`), never shipped, never a runtime dependency. CI now runs the LangChain hook test. It stays out of the runtime dependencies and the `proxy` extra.

## D-030 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The token binds the digest of the **raw** arguments (JSON types kept), while the record binds the mapped event. The receipt carries both the raw digest and an event digest the adapter recomputes itself.
**Problem.** The mapping of D-025 is many-to-one, so a token bound only to the mapped event would allow swapping `true` for `"true"`. The auditor has the record's event digest but never the raw arguments.
**Alternatives.** Bind only the event digest (weaker); store raw arguments in the record (changes the record schema, leaks more into the log).

## D-031 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The token names one adapter (`audience`), lives 30 s (adapter cap 5 min), and is claimed durably, unique per nonce **and** per record, before the tool runs.
**Problem.** A nonce alone lets a buggy or hostile enforcer issue two tokens for one record; claiming after execution allows double execution on a crash; without an audience a token works at every adapter.
**Alternatives.** In-memory replay cache (forgets on restart); claim after execution (at-least-once).
**Consequence.** At-most-once execution; a crash leaves an ALLOW record without a receipt, which receipt matching reports.

## D-032 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Claims and receipts live in the adapter's own database, not in the enforcer's record store; token and receipt formats live in `record/` so the auditor can read them without importing enforcement code.
**Problem.** Receipt matching is only evidence if the two sides keep separate logs.
**Alternatives.** One shared database (one party could rewrite both).

## D-033 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** A call approval adds the approved call's event digest to a `grants` set in the monitor state; the next matching call that would be ESCALATE is allowed and the grant is removed. DENY is never overridden.
**Problem.** A temporal condition such as `ONCE(approval(action="x"))` stays true for ever and covers every call of that action. The acceptance requirement is that an approval unlocks only its action.
**Alternatives.** Policy conditions only (authors must get single use right by hand); a flag outside the monitor state (not committed in the record, so not auditable).
**Consequence.** Which approval unlocked which action is visible from the state commitments. This is a candidate dependent claim.

## D-034 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The approval is a separately signed document (approver key), stored beside the chain; the monitor event is derived from it by a fixed function and carries its digest. The auditor verifies the signature and re-derives the event.
**Problem.** With only the enforcer's record signature, a compromised enforcer could write approval events itself.
**Alternatives.** Trust the enforcer for approvals; put the whole signed approval in the event arguments (does not fit the scalar alphabet).
**Consequence.** Unsigned approval events, which Phase 1-3 tests used, are now audit findings. Standing approvals must be signed too.

## D-035 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The agent retries the call after approval; the gateway records pending approvals before deciding the next call. The queue marks an approval applied before recording it.
**Alternatives.** Block the MCP call until a human answers (timeouts); execute the stored call automatically (runs an action the agent may no longer want).

## D-036 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** `match-receipts` compares the adapter's separate receipt log with the record log by record hash, and reports orphan receipts, missing receipts, duplicates, execution without ALLOW, mismatches and bad signatures.
**Problem.** A chain alone cannot show that a tool ran without a record, or that an allowed call was hidden or never executed.
**Consequence.** It depends on an honest adapter; a call made around the adapter leaves no trace (reported as a limit in the evaluation).

## D-037 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Anchors are signed, chained entries in a JSONL file, each with an RFC 6962 style Merkle root over a batch of record hashes; anchoring is run on demand.
**Alternatives.** Anchor every record (cost); public testnet now (would disclose before filing); automatic anchoring inside the gateway (couples the enforcer to the anchor; can be added).
**Consequence.** Records after the last anchor are not protected against truncation. Merkle anchoring is prior art: dependent claim only.

## D-038 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** Evaluation method: stateless baselines run on the same engine in a strict and a permissive form; temporal ground truth comes from separate Python oracles; attacks the design cannot detect are run and reported beside those it can.
**Problem.** A single weak baseline, or a mutation list containing only detectable attacks, would overstate the technical effect in the specification.
**Consequence.** The strict baseline misses no violation, so the honest claim against it is about legitimate calls wrongly blocked, not about violations caught.

## D-039 · 2026-12-29 · Assistant-proposed, awaiting user review · Accepted
**Decision.** The dashboard is a FastAPI service with one plain HTML page, driven by a scripted agent. All store access runs on one worker thread. Tampering is only ever applied to a copy of the log.
**Problem.** A demo needs the approver's key in a web page's server, which must not be usable by other web pages or other machines.
**Alternatives.** React front end (more to defend in a viva); no authentication on localhost (any web page could send requests to it).
**Consequence.** A per-run token, a host-name check and a loopback-only port. No accounts or TLS: demo only.
