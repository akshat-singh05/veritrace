"""Evidence integrity (Phase 6): tamper with honest logs and see which audit command notices.

    python eval/mutation_tests.py [--quick]

For each seed an honest workload is produced by the real gateway, approver, adapter and
anchor. Each mutant is a fresh copy of those files with one attack applied. Categories marked
"limit" are attacks the design does not claim to detect; they are run and reported too.
"""

from __future__ import annotations

import argparse
import json
import random
import shutil
import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common import RESULTS, SCRATCH, Workbench, save_json, table

from veritrace.adapter.tool_adapter import ToolAdapter
from veritrace.anchor.log import anchor_pending
from veritrace.auditor.anchors import verify_anchors
from veritrace.auditor.matching import match_receipts
from veritrace.auditor.verifier import Verifier
from veritrace.canon import canonical_json, sha256_hex
from veritrace.escalation.queue import ApprovalQueue
from veritrace.escalation.service import approve
from veritrace.gateway.interceptor import Escalations, Interceptor
from veritrace.gateway.tokens import TokenIssuer
from veritrace.policy import Event, Monitor, load_policy
from veritrace.policy.arguments import raw_arguments_digest
from veritrace.record import RecordStore
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.recorder import Recorder
from veritrace.record.signing import sign_record

POLICY = load_policy(
    """
    DEFAULT DENY
    ALLOW read_file()
    ALLOW send_email()
    DENY send_email(to =~ "*@evil.test") IF ONCE(read_file(path =~ "customers/*"))
    ESCALATE pay(amount > 100)
    ALLOW pay(amount <= 100)
    """
)
WORKLOAD_CALLS = 50
BATCH = 8
TOOLS: dict[str, Callable[..., str]] = {
    "read_file": lambda path: path,
    "send_email": lambda to: to,
    "pay": lambda amount: str(amount),
}


def random_call(rng: random.Random) -> tuple[str, dict[str, Any]]:
    kind = rng.choice(["read_file", "send_email", "pay"])
    if kind == "read_file":
        folder = rng.choice(["workspace", "workspace", "customers"])
        return kind, {"path": f"{folder}/{rng.randrange(20)}.csv"}
    if kind == "send_email":
        return kind, {"to": f"u{rng.randrange(20)}@{rng.choice(['corp.example', 'evil.test'])}"}
    return kind, {"amount": rng.choice([10, 50, 90, 200, 900])}


def build_honest_log(bench: Workbench, folder: Path, seed: int, *, anchor: bool = True) -> None:
    """records.db, adapter.db and anchors.jsonl as an honest deployment would leave them."""
    rng = random.Random(seed)
    queue = ApprovalQueue(folder / "queue.db")
    with RecordStore(folder / "records.db") as records, ReceiptStore(folder / "adapter.db") as rs:
        recorder = Recorder(records, POLICY, bench.enforcer)
        gateway = Interceptor(
            recorder,
            bench.agent_id,
            TokenIssuer(bench.enforcer, bench.tool.cert_id),
            Escalations(queue, bench.trust),
        )
        adapter = ToolAdapter(bench.tool, bench.trust, rs)
        for name, fn in TOOLS.items():
            adapter.register(name, fn)

        def call(tool: str, args: dict[str, Any]) -> None:
            out = gateway.decide(tool, args)
            if out.allowed:
                adapter.execute(tool, args, out.token)
            elif out.request_id and rng.random() < 0.7:
                approve(queue, out.request_id, bench.approver)
                retry = gateway.decide(tool, args)
                adapter.execute(tool, args, retry.token)

        call("pay", {"amount": 500})  # guarantees at least one escalation
        for _ in range(WORKLOAD_CALLS):
            call(*random_call(rng))
        call("read_file", {"path": "workspace/end.csv"})  # an executed call at the tail
        gateway.decide("delete_all", {})  # and a denied, never-executed one after it
        if anchor:
            anchor_pending(
                records, folder / "anchors.jsonl", bench.enforcer, batch_size=BATCH, flush=True
            )
    queue.close()


# ------------------------------------------------------------------------------- mutations
def sql(database: Path) -> sqlite3.Connection:
    """The attacker: direct database access, append-only triggers removed."""
    db = sqlite3.connect(database, isolation_level=None)
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        db.execute(f"DROP TRIGGER {name}")
    return db


def flip(data: bytes, rng: random.Random) -> bytes:
    i = rng.randrange(len(data))
    return data[:i] + bytes([data[i] ^ rng.choice([0x01, 0x20, 0x80])]) + data[i + 1 :]


def edit_blob(database: Path, tbl: str, column: str, key: str, rng: random.Random) -> None:
    db = sql(database)
    keys = [r[0] for r in db.execute(f"SELECT {key} FROM {tbl}")]
    chosen = rng.choice(keys)
    (blob,) = db.execute(f"SELECT {column} FROM {tbl} WHERE {key} = ?", (chosen,)).fetchone()
    db.execute(f"UPDATE {tbl} SET {column} = ? WHERE {key} = ?", (flip(bytes(blob), rng), chosen))
    db.close()


def executed_hashes(folder: Path) -> set[str]:
    with ReceiptStore(folder / "adapter.db", read_only=True) as rs:
        return {json.loads(raw)["record_hash"] for raw in rs.iter_raw()}


def rows(folder: Path) -> list[tuple[int, str]]:
    db = sqlite3.connect(folder / "records.db")
    out = db.execute("SELECT seq, record_hash FROM records ORDER BY seq").fetchall()
    db.close()
    return out


def m_edit_record(f: Path, b: Workbench, rng: random.Random) -> None:
    edit_blob(f / "records.db", "records", "record", "seq", rng)


def m_edit_event(f: Path, b: Workbench, rng: random.Random) -> None:
    edit_blob(f / "records.db", "records", "event", "seq", rng)


def m_edit_receipt(f: Path, b: Workbench, rng: random.Random) -> None:
    edit_blob(f / "adapter.db", "receipts", "receipt", "id", rng)


def m_delete_middle(f: Path, b: Workbench, rng: random.Random) -> None:
    seq = rng.choice([s for s, _ in rows(f)][:-1])
    db = sql(f / "records.db")
    db.execute("DELETE FROM records WHERE seq = ?", (seq,))
    db.close()


def m_reorder(f: Path, b: Workbench, rng: random.Random) -> None:
    a, c = rng.sample([s for s, _ in rows(f)], 2)
    db = sql(f / "records.db")
    for new, old in ((-1, a), (a, c), (c, -1)):
        db.execute("UPDATE records SET seq = ? WHERE seq = ?", (new, old))
    db.close()


def _forge(f: Path, signer: Any, event: Event, principal: str, verdict: str | None) -> None:
    """Append a correctly chained record signed by ``signer`` (optionally lying about δ)."""
    db = sql(f / "records.db")
    seq, tip_hash, record_bytes, event_bytes = db.execute(
        "SELECT seq, record_hash, record, event FROM records ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    tip = json.loads(record_bytes)
    monitor = Monitor(POLICY)
    previous = monitor.state_from_canonical(tip["serialized_prev_state"])
    state = monitor.step(previous, Event.from_dict(json.loads(event_bytes))).state
    result = monitor.step(state, event)
    record = sign_record(
        {
            "seq": seq + 1,
            "prev_record_hash": tip_hash,
            "policy_hash": POLICY.policy_hash,
            "prev_state_digest": state.digest(),
            "serialized_prev_state": state.canonical(),
            "event_digest": event.digest(),
            "verdict": verdict or result.decision.verdict.value,
            "next_state_digest": result.state.digest(),
            "timestamp": tip["timestamp"] + 1,
            "enforcer_cert_id": signer.cert_id,
            "agent_cert_id": principal,
        },
        signer,
    )
    body = canonical_json(record.to_dict())
    db.execute(
        "INSERT INTO records (seq, record_hash, record, event) VALUES (?, ?, ?, ?)",
        (seq + 1, sha256_hex(body), body, canonical_json(event.canonical())),
    )
    db.close()


def m_forged_record(f: Path, b: Workbench, rng: random.Random) -> None:
    call = Event.tool_call("send_email", {"to": f"x{rng.randrange(999)}@corp.example"})
    _forge(f, b.agent, call, b.agent_id, None)  # a compromised agent signs with its own key


def m_wrong_verdict(f: Path, b: Workbench, rng: random.Random) -> None:
    call = Event.tool_call("delete_all", {"n": rng.randrange(999)})
    _forge(f, b.enforcer, call, b.agent_id, "ALLOW")  # enforcer key, but δ says DENY


def m_forged_approval(f: Path, b: Workbench, rng: random.Random) -> None:
    event = Event.approval({"action": "pay", "note": f"n{rng.randrange(999)}"})
    _forge(f, b.enforcer, event, b.approver.cert_id, None)


def m_drop_executed_record(f: Path, b: Workbench, rng: random.Random) -> None:
    done = executed_hashes(f)
    seq = rng.choice([s for s, h in rows(f) if h in done])
    db = sql(f / "records.db")
    db.execute("DELETE FROM records WHERE seq = ?", (seq,))
    db.close()


def m_truncate_tail(f: Path, b: Workbench, rng: random.Random) -> None:
    last = rows(f)[-1][0]
    db = sql(f / "records.db")
    db.execute("DELETE FROM records WHERE seq > ?", (last - rng.randint(1, 10),))
    db.close()


def m_truncate_unexecuted(f: Path, b: Workbench, rng: random.Random) -> None:
    last = rows(f)[-1][0]  # the denied call: no receipt exists for it
    db = sql(f / "records.db")
    db.execute("DELETE FROM records WHERE seq = ?", (last,))
    db.close()


def m_run_without_record(f: Path, b: Workbench, rng: random.Random) -> None:
    """The gateway signs a token for a decision it never writes to the real log."""
    shadow = f / "shadow.db"
    shutil.copy(f / "records.db", shadow)
    args = {"path": f"workspace/hidden-{rng.randrange(999)}"}
    with RecordStore(shadow) as store:
        hidden = Recorder(store, POLICY, b.enforcer).record(
            Event.tool_call("read_file", args), b.agent_id
        )
    token = TokenIssuer(b.enforcer, b.tool.cert_id).issue(
        hidden, "read_file", raw_arguments_digest(args)
    )
    with ReceiptStore(f / "adapter.db") as rs:
        adapter = ToolAdapter(b.tool, b.trust, rs)
        adapter.register("read_file", TOOLS["read_file"])
        adapter.execute("read_file", args, token.to_dict())


def m_direct_call(f: Path, b: Workbench, rng: random.Random) -> None:
    TOOLS["read_file"](path="workspace/direct")  # no adapter, so no log anywhere changes


def m_nothing(f: Path, b: Workbench, rng: random.Random) -> None:
    pass


@dataclass(frozen=True)
class Category:
    name: str
    apply: Callable[[Path, Workbench, random.Random], None]
    anchored: bool = True
    limit: bool = False  # not claimed to be detectable


CATEGORIES = [
    Category("edit a record byte", m_edit_record),
    Category("edit an event byte", m_edit_event),
    Category("edit a receipt byte", m_edit_receipt),
    Category("delete a record (not the last)", m_delete_middle),
    Category("reorder two records", m_reorder),
    Category("insert a record signed by the agent", m_forged_record),
    Category("enforcer signs a wrong verdict", m_wrong_verdict),
    Category("enforcer invents an approval", m_forged_approval),
    Category("drop a record, keep its receipt", m_drop_executed_record, anchored=False),
    Category("truncate the tail (anchored)", m_truncate_tail),
    Category("run a tool with no record", m_run_without_record),
    Category("truncate unexecuted tail, no anchor", m_truncate_unexecuted, False, limit=True),
    Category("call the tool around the adapter", m_direct_call, limit=True),
]
DETECTORS = ("verify-all", "match-receipts", "verify-anchors")


def audit(folder: Path, bench: Workbench, anchored: bool) -> dict[str, bool]:
    records = RecordStore(folder / "records.db", read_only=True)
    receipts = ReceiptStore(folder / "adapter.db", read_only=True)
    with records, receipts:
        return {
            "verify-all": not Verifier(POLICY, bench.trust).verify_all(records).ok,
            "match-receipts": not match_receipts(records, receipts, bench.trust).ok,
            "verify-anchors": anchored
            and not verify_anchors(records, folder / "anchors.jsonl", bench.trust).ok,
        }


def run(quick: bool = False) -> str:
    seeds = [101, 102] if quick else [101, 102, 103, 104, 105]
    per_seed = 3 if quick else 40
    tally = {c.name: {"mutants": 0, "any": 0, **dict.fromkeys(DETECTORS, 0)} for c in CATEGORIES}
    false_alarms = controls = 0
    with tempfile.TemporaryDirectory() as tmp:
        bench = Workbench(Path(tmp))
        for seed in seeds:
            bases = {}
            for anchored in (True, False):
                base = Path(tmp) / f"base-{seed}-{anchored}"
                base.mkdir()
                build_honest_log(bench, base, seed, anchor=anchored)
                controls += 1
                false_alarms += any(audit(base, bench, anchored).values())
                bases[anchored] = base
            rng = random.Random(seed * 7919)
            for category in CATEGORIES:
                for _ in range(per_seed):
                    work = Path(tmp) / "mutant"
                    shutil.copytree(bases[category.anchored], work)
                    category.apply(work, bench, rng)
                    found = audit(work, bench, category.anchored)
                    row = tally[category.name]
                    row["mutants"] += 1
                    row["any"] += any(found.values())
                    for name in DETECTORS:
                        row[name] += found[name]
                    shutil.rmtree(work)
    out = SCRATCH if quick else RESULTS
    data = {
        "seeds": seeds,
        "mutants_per_category_per_seed": per_seed,
        "workload_calls": WORKLOAD_CALLS,
        "anchor_batch": BATCH,
        "honest_logs_checked": controls,
        "honest_logs_flagged": false_alarms,
        "categories": [
            {"name": c.name, "claimed_detectable": not c.limit, "anchored": c.anchored}
            | tally[c.name]
            for c in CATEGORIES
        ],
    }
    save_json(out, "mutation", data)

    def rows_for(limit: bool) -> list[list[object]]:
        return [
            [
                c.name,
                tally[c.name]["mutants"],
                *[tally[c.name][d] for d in DETECTORS],
                f"{100 * tally[c.name]['any'] / tally[c.name]['mutants']:.1f}%",
            ]
            for c in CATEGORIES
            if c.limit is limit
        ]

    header = ["Attack", "Mutants", *DETECTORS, "Detected"]
    return (
        f"Seeds {seeds}, {per_seed} mutants per attack per seed. Honest logs flagged: "
        f"{false_alarms} of {controls}.\n\n"
        + table(header, rows_for(False))
        + "\nAttacks the design does **not** claim to detect (run to keep the claim honest):\n\n"
        + table(header, rows_for(True))
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="small run, written to eval/scratch")
    print(run(parser.parse_args().quick))
