# Policy language and monitor (Phase 1)

Implements invention element 1: a temporal monitor with bounded, canonically serializable state.
Code: [`veritrace/policy/`](../veritrace/policy/). Examples: [`policies/`](../policies/).
Demo: `python -m veritrace.policy replay policies/email/no_exfiltration.policy trace.jsonl`.

## 1. What it does

The monitor is a pure function

```
step(policy, prev_state, event) -> (verdict, next_state)
```

It uses no clock, no randomness, no I/O and no LLM. The same inputs always give the same
outputs. This is the function an independent auditor re-runs from the stored `prev_state`.

```mermaid
flowchart LR
    E[event] --> M{{step}}
    S0[prev_state] --> M
    P[policy] --> M
    M --> V[verdict: ALLOW / DENY / ESCALATE]
    M --> S1[next_state]
    S0 -. digest .-> D0[prev_state_digest]
    S1 -. digest .-> D1[next_state_digest]
```

## 2. The language by example

```
DEFAULT DENY                          # what happens if no rule fires (DENY if omitted)
LIMIT 64                              # max values stored per parameter set (default 64)
DEFINE external($x) = NOT $x =~ "*@corp.example"      # predicate macro
SET internal = ["a@corp.example", "b@corp.example"]  # named set

ALLOW read_file()
ALLOW send_email()

RULE no_exfiltration:
DENY send_email(to=$x) IF external($x)
                       AND ONCE(read_file(path =~ "customers/*"))
                       AND NOT ONCE(approval(action="send_email"))
```

* A **rule** is `VERDICT trigger [IF condition]`. The trigger is a tool name (or `*` for any tool call)
  with argument constraints. `to=$x` binds the rule variable `$x`.
* **Argument constraints**: `=  !=  =~` (glob) `!~  <  <=  >  >=  IN  NOT IN`. Comparisons are
  type-strict (`1` is not `"1"`); ordering works on integers only; globs use `fnmatch` rules
  (case-sensitive, `*` also matches `/`).
* **Conditions** combine `AND OR NOT`, comparisons on rule variables (`$amount > 1000`), macros, and
  the temporal operators below.
* **Verdict precedence**: DENY > ESCALATE > ALLOW. Every rule whose trigger and condition hold
  contributes; the strongest wins. If none holds, the `DEFAULT` applies.

### Temporal operators (past time)

| Operator | True now iff |
|---|---|
| `ONCE(p)` | p is true now or was true at any earlier step |
| `HISTORICALLY(p)` | p has been true at every step so far, including now |
| `PREV(p)` | p was true at the immediately previous step (false at the first step) |
| `p SINCE q` | q was true at some step, and p has been true at every step after it, up to now |
| `COUNT(p) op n` | the number of steps so far (including now) at which p was true satisfies `op n` |

Inside a temporal operator, `p` is built from **event patterns** such as
`read_file(path =~ "customers/*")`, combined with `AND OR NOT` and further temporal operators.
An event pattern matches the event at one past step.

`approval(...)` is a reserved event kind: a signed human approval enters the monitor as an event
(element 4). A tool call cannot be named `approval`, so an agent cannot forge one. Approval events
advance state and always get verdict ALLOW; they cannot be rule triggers.

## 3. Parameters and why the state stays small

`ONCE(approval(action="add_payee", payee=$p))` is true for *some set of values of $p*. The monitor
stores that set exactly, as either a finite set ("exactly these values") or a cofinite set
("every value except these"). Both are closed under AND / OR / NOT, so no approximation is needed
(`veritrace/policy/rel.py`). A parameter-free formula's set is just ALL (true) or NONE (false).

Compile-time restrictions that make this work (violations are `PolicyCompileError`):

1. Each *outermost* temporal formula mentions **at most one** rule variable, bound by the trigger.
2. Comparisons on rule variables (`$x =~ ...`) are allowed only at the top level, not inside
   temporal operators; inside them, constrain the event argument directly.
3. `COUNT(...)` cannot mention rule variables (it is a plain counter).
4. Event patterns may appear only inside temporal operators.

## 4. State, serialization and the size bound

State = one slot per temporal operator, numbered in pre-order. A slot is either a set (finite or
cofinite) or a counter. Canonical form, serialized with RFC 8785 (JCS):

```json
{"nodes":[{"cof":false,"vals":["alice","bob"]},{"n":2}],"v":1}
```

* Values inside a set are sorted (integers, then strings), so equal states have equal bytes.
* `state.digest()` = SHA-256 of those bytes: the `prev_state_digest` / `next_state_digest`.
* `Monitor.state_from_canonical` re-checks everything (slot layout and types, sortedness, no
  duplicates, set size ≤ `LIMIT`, counter range) and rejects non-canonical input.

**Documented upper bound** (`Policy.max_state_bytes()`): per set slot at most `LIMIT` values, each
at most `MAX_BOUND_LEN = 256` characters (≤ 6 bytes each in JSON); per counter slot ≤ 7 digits
(counters saturate at `n + 1`, and `n ≤ 1,000,000`). The bound does **not** grow with trace length.
Tests assert `len(serialized state) <= max_state_bytes()` at every step of random traces.

**Fail closed at the bound.** If an event would add a value beyond `LIMIT`, or bind a value longer
than 256 characters, the verdict is `DENY` with reason `state_bound` and the state is left
unchanged. The agent is never allowed an action the monitor could not remember.

## 5. Decisions worth defending in the viva

* **Attempt semantics.** Every event advances state whatever its verdict. A denied `read_file` still
  counts as a read attempt for later `ONCE(read_file(...))` rules. This errs on the safe side.
* **Inclusive operators.** `ONCE` and `HISTORICALLY` include the current event, as in standard
  past-time LTL.
* **Missing arguments never match.** A call that omits an argument does not match a rule that
  constrains it (even with `!=` or `NOT IN`). Write allow-lists that *require* the argument, for
  example `ALLOW transfer(payee=$p)`, so a call without a payee falls to the default DENY.
* **Paths are not normalized.** `workspace/../etc/passwd` matches `workspace/*`. The sandbox policy
  adds explicit traversal rules; normalization belongs in the gateway (Phase 3).
* **The policy hash** covers the compiled tree: rules in order, verdicts, default, limit and state
  layout. Comments, whitespace, macro names and set-member order do not change it; any semantic
  change does (tests in `tests/test_policy_language.py`).

## 6. How it is tested

| Claim | Test |
|---|---|
| Each operator matches its definition | `tests/test_policy_monitor.py` |
| Incremental monitor equals a naive evaluator that re-reads the whole trace | `tests/test_policy_properties.py::test_monitor_equals_reference_semantics` (random policies and traces) |
| Same trace gives same verdicts and state digests | `test_determinism_roundtrip_and_bounded_state` |
| Serialize / deserialize round trip | same test, plus `test_state_roundtrip_and_digest_stability` |
| State size stays bounded | same test, plus `test_state_never_exceeds_documented_bound_over_long_traces` |
| One step from deserialized state equals the step from live state (auditor relies on this) | `test_step_depends_only_on_state_and_event_not_on_history` |
| Tampered state is rejected | `test_tampered_or_malformed_state_is_rejected` |
| 12 example policies behave as documented | `tests/test_policy_examples.py` |

## 7. Known limits (state them honestly in the specification)

* Values are strings and integers only. No floats, booleans, lists or nested objects (the gateway
  flattens or digests richer arguments).
* At most one rule variable per outermost temporal formula (a deliberate expressiveness-for-boundedness
  trade). Policies that relate two parameters across time are not expressible.
* No metric-time operators (for example "within 5 minutes"): the monitor has no clock, which is what
  keeps it deterministic. Time-based policies would need timestamps passed in as event arguments.
* `SUM` / cumulative-amount aggregates are not implemented.
* Policy correctness is the author's responsibility; the monitor proves conformance, not wisdom.
