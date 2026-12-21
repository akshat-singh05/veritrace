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
