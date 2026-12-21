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
