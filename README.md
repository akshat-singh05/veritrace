# VeriTrace

Verifiable runtime enforcement of temporal policies for autonomous AI agents.

> **Confidential: patent-pending work in progress. Private repository. Do not publish.**
> All rights reserved. No licence is granted.

VeriTrace sits between an LLM agent and its tools. Each tool call is checked by a deterministic temporal policy monitor (ALLOW / DENY / ESCALATE). Each decision is recorded in a signed record that commits to the monitor's state before and after. A tool runs only with a single-use token bound to that record, and returns a signed receipt. An independent auditor can verify one decision in O(1), spot-check a sample, and detect bypassed or suppressed actions.

See [CLAUDE.md](CLAUDE.md) for the full brief and phase plan, and [docs/threat-model.md](docs/threat-model.md) for the threat model.

## Status

Phases 1 to 7 are built: temporal monitor, signed state-committed records, MCP proxy, execution
tokens and receipts, signed approvals, independent auditor and Merkle anchoring. Phase 8 is
partly done: [docs/evaluation.md](docs/evaluation.md) has everything that needs no API key.
The dashboard (Phase 9, [docs/dashboard.md](docs/dashboard.md)) is built. AgentDojo is not done.

Try it (dashboard in Docker):

```powershell
docker compose up --build
```

or in the terminal:

```powershell
python eval/pipeline_demo.py
```

```powershell
python eval/run_all.py --quick
```

## Develop

Python 3.11+ (developed on 3.12). On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pre-commit install
python -m invoke check
```

On Linux/macOS, activate with `source .venv/bin/activate` instead. Tasks: `python -m invoke --list`.

## Layout

See Section 6 of [CLAUDE.md](CLAUDE.md). Keys live in `./keys/` (gitignored); only demo keys are ever generated.
