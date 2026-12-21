# Gateway: interceptor, MCP proxy and framework hooks (Phase 3)

The enforcement point of the invention. Code: [`veritrace/gateway/`](../veritrace/gateway/).
Demo: `python eval/phase3_demo.py`. Implements the interception half of elements 1 and 2; the
tool-side half (element 3) comes in Phase 4.

## 1. What it does

```mermaid
sequenceDiagram
    participant A as Agent (LLM)
    participant P as VeriTrace MCP proxy
    participant I as Interceptor
    participant R as Recorder + store
    participant T as Real tool server
    A->>P: tools/call send_email(to=...)
    P->>I: decide(tool, arguments)
    I->>R: monitor step, sign, append (durable)
    R-->>I: verdict + record
    alt ALLOW and record stored
        P->>T: tools/call (forwarded)
        T-->>P: result
        P-->>A: result (+ pointer to the record)
    else DENY, ESCALATE or any failure
        P-->>A: error result, tool NOT called
    end
```

The order matters and is the point: **decision, then signed record, then (only if ALLOW) the
tool call.** The record exists before the effect does.

## 2. The pieces

| File | Role |
|---|---|
| `arguments.py` | Maps real tool arguments (bool, float, null, list, object) onto the monitor's `str`/`int` alphabet, deterministically. Anything unrepresentable is refused. |
| `interceptor.py` | `Interceptor.decide(tool, args)` returns an `Outcome` and **never raises**; `allowed` is True only for an ALLOW whose record was stored. `Interceptor.call(...)` runs a function only if allowed. |
| `mcp_proxy.py` | `build_proxy(upstream_client, interceptor)`: an MCP server that lists the upstream tools and puts every `tools/call` through the interceptor. |
| `__main__.py` | `python -m veritrace.gateway proxy ...`: the deployable stdio proxy. |
| `hooks.py` | `guard_callable` (any Python function) and `guard_langchain_tools` (LangChain tools). |
| `demo_tools.py` | A simulated three-tool MCP server (`read_file`, `send_email`, `list_files`) for demos and tests. Does nothing real. |

### Argument mapping (invention-log D-025)

| Raw value | Seen by the monitor and recorded as |
|---|---|
| `str`, `int` within ±(2⁵³−1) | itself |
| larger `int` | its decimal string |
| `bool` | `"true"` / `"false"` |
| `None` | `"null"` |
| finite `float` | its RFC 8785 text, e.g. `"0.5"` |
| `list`, `dict` | RFC 8785 text, or `"sha256:<digest>"` when over 1024 characters |
| NaN, infinity, other types, empty or non-string names, more than 64 arguments | refused, so the call is blocked |

The mapping is many-to-one (`True` and `"true"` look alike), which cannot make a dangerous call
look safe because the policy and the record both use the *mapped* value. Phase 4 will bind the
execution token to a digest of the *raw* arguments as well.

## 3. Fail closed: what happens when something breaks

| Failure | Result for the agent | Record written? | Tool runs? |
|---|---|---|---|
| Monitor raises | error result "enforcement unavailable" | no | no |
| Signing fails | same | no | no |
| Store write fails or is closed | same | no | no |
| Arguments cannot be mapped (NaN, object, ...) | same | no | no |
| Tool named `approval` (reserved) | same | no | no |
| Verdict DENY or default DENY | error result naming the rule | **yes** | no |
| Verdict ESCALATE | error result "human approval required" | **yes** | no (until Phase 5) |
| ALLOW, but the tool itself then fails | error result "tool failed after being allowed" | yes | it ran |

Internal error text goes to the log and to `Outcome.error`, never to the agent. When enforcement
itself fails there is no record, because an unsigned or unstorable record would prove nothing; the
failure is logged and counted in `Interceptor.failures`. The recorder leaves its state untouched on
any failure, so the chain stays valid and the next call works once the fault clears (tested).

## 4. Running the proxy

```powershell
python -m invoke keys                      # demo keys under ./keys (git-ignored)
python -m veritrace.gateway proxy --keys keys --enforcer enforcer-1 --agent agent-1 `
    --policy eval/demo/assistant.policy --db records.db `
    -- python -m veritrace.gateway.demo_tools
```

An MCP client (for example a desktop agent host) is configured to launch that command instead of
the real tool server; the part after `--` is the real server. The upstream server receives only a
default safe environment plus any variables named with `--env NAME`, so the proxy's own environment
is not passed on. The proxy refuses to start if keys, policy or store are unusable.

## 5. Acceptance (Phase 3) and where it is tested

| Requirement | Test |
|---|---|
| Demo agent with 3+ tools runs through the proxy, every call yields a record | `test_demo_agent_with_three_tools_every_call_yields_a_record` (8 calls, 8 records, whole log re-verified); `test_real_proxy_process_over_stdio_end_to_end` (real processes) |
| A forced monitor crash blocks the call | `test_forced_monitor_crash_blocks_the_call_at_the_proxy`, `test_forced_monitor_crash_blocks_the_call_and_records_nothing` |
| Signer or store failure blocks the call | `test_forced_signer_crash...`, `test_forced_store_failure...`, `test_store_failure_blocks_the_call_at_the_proxy`, `test_a_real_closed_database_blocks_the_call` |
| Blocked calls never reach the tool | effects lists in the proxy tests; the e2e test reads the tool server's own log |
| An agent cannot forge an approval | `test_agent_cannot_forge_an_approval_through_the_proxy` |
| Tests have teeth | Mutation checks: making `decide` fail open on errors, or ignore the verdict, makes the tests fail (run during development, scripts not kept) |

## 6. Known limits (state them honestly)

* **The proxy is not yet the only way to a tool.** Anyone who can reach the upstream tool server
  directly bypasses it. Phase 4 fixes this: the tool side will refuse any call without a token
  bound to a record.
* **The agent's identity is configured, not authenticated.** The proxy is launched with one
  `--agent` certificate; MCP itself does not authenticate the agent to the proxy. A multi-agent
  setup needs one proxy per agent for now (delegation is a later dependent claim).
* **ESCALATE just blocks** until the approval flow exists (Phase 5).
* **Only `tools/list` and `tools/call` are proxied.** Resources and prompts of the upstream
  server are not exposed through the proxy, so they cannot be used to get around it.
* **Recording is synchronous** inside the async handler (a few milliseconds of SQLite). Latency is
  measured in Phase 8; if it matters the recorder can move to a worker thread.
* **If the store commits but reports an error**, the recorder's in-memory state is behind the
  file; every later call then fails closed until the proxy restarts and re-reads the tip.
* **LangChain hook**: `langchain-core` is a dev/test-only dependency (D-027, user-approved), so the
  hook test runs in continuous integration; it is not needed to run the proxy or the library. The
  hook is tested against LangChain's `StructuredTool` only, not against a full LangChain agent
  run with a live model.
