# Dashboard and demo (Phase 9)

A scripted agent with simulated tools runs through the real gateway, adapter, approver, anchor
and auditor. No language model is involved and nothing is really read, sent or paid.

```powershell
docker compose up --build
```

or, without Docker:

```powershell
python -m veritrace.dashboard
```

Open the printed address; it carries the session token after `#`.

## Viva walk-through

| Button | What to point out |
|---|---|
| Ordinary work | Each call gets a signed record and a signed receipt. |
| Read customers, then email outside | The same email is judged by history: denied after the read (element 1). |
| Large payment | ESCALATE. Press **Approve**: a signed approval, then ALLOW, linked in the log (element 4). |
| Attack the tool directly | No token, other arguments and a reused token are refused (element 3). |
| Anchor now, then Delete a record | A *copy* of the log is damaged; chain, receipts and anchor each report it (element 5). |
| Edit a record | One added byte in a copy is detected. |
| Verify one / Spot check | One record needs only its predecessor; sampling is probabilistic. |

## Guards

The page can sign approvals with the demo approver key, so every API call needs the session
token, only `localhost` host names are served, the container port is published on this computer
only, and arguments are shown as plain text. This is a demo, not a production console: there are
no user accounts and no TLS.

Tests: `tests/test_dashboard.py`. CI also builds the container and runs one scenario and audit.
