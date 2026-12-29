"""Audit cost against trace length, and how often a spot check notices tampering.

    python eval/audit_cost.py [--quick]

One chain is grown to 10^2, 10^3, 10^4 and 10^5 records and audited at each size. The chain
is *built* with PRAGMA synchronous=OFF to save time; that does not affect reading it.
"""

from __future__ import annotations

import argparse
import math
import random
import shutil
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from common import RESULTS, SCRATCH, Workbench, across_runs, loglog_plot, save_json, table
from mutation_tests import POLICY, random_call, sql

from veritrace.auditor.__main__ import spot_check
from veritrace.auditor.verifier import Verifier
from veritrace.policy import Event
from veritrace.record import RecordStore
from veritrace.record.recorder import Recorder

SPOT_K = 50
SINGLES = 100  # verify-record calls per run


def _ms(start: int) -> float:
    return (time.perf_counter_ns() - start) / 1e6


def grow(store: RecordStore, recorder: Recorder, agent: str, rng: random.Random, size: int) -> None:
    while recorder.next_seq < size:
        tool, args = random_call(rng)
        recorder.record(Event.tool_call(tool, args), agent)


def measure(store: RecordStore, verifier: Verifier, size: int, runs: int) -> dict[str, Any]:
    single, spot, full = [], [], []
    for run_index in range(runs):
        rng = random.Random(1000 + run_index)
        times = []
        for seq in (rng.randrange(size) for _ in range(SINGLES)):
            start = time.perf_counter_ns()
            report = verifier.verify_record(store, seq)
            times.append(_ms(start))
            assert report.ok, report.findings
        single.append(statistics.median(times))
        start = time.perf_counter_ns()
        assert spot_check(verifier, store, SPOT_K, 2000 + run_index).ok
        spot.append(_ms(start))
        start = time.perf_counter_ns()
        assert verifier.verify_all(store).ok
        full.append(_ms(start))
    return {
        "records": size,
        "verify_record_ms": across_runs(single),
        "spot_check_ms": across_runs(spot),
        "verify_all_ms": across_runs(full),
    }


def detection(bench: Workbench, base: Path, size: int, trials: int) -> list[dict[str, Any]]:
    """Tamper with ``m`` records, spot-check ``k`` with many seeds, count the hits."""
    out = []
    verifier = Verifier(POLICY, bench.trust)
    for tampered in (1, 10, 50):
        copy = base.with_name(f"tampered-{tampered}.db")
        shutil.copy(base, copy)
        db = sql(copy)
        for seq in random.Random(tampered).sample(range(size), tampered):
            db.execute(
                "UPDATE records SET event = CAST(event || ' ' AS BLOB) WHERE seq = ?", (seq,)
            )
        db.close()
        with RecordStore(copy, read_only=True) as store:
            for k in (50, 200):
                hits = sum(not spot_check(verifier, store, k, s).ok for s in range(trials))
                out.append(
                    {
                        "records": size,
                        "tampered": tampered,
                        "sampled": k,
                        "trials": trials,
                        "detected": hits,
                        "hypergeometric": 1 - math.comb(size - tampered, k) / math.comb(size, k),
                    }
                )
    return out


def run(quick: bool = False) -> str:
    sizes = [100, 1000] if quick else [100, 1000, 10_000, 100_000]
    runs, trials = (2, 20) if quick else (5, 200)
    detect_size = 1000
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        bench = Workbench(Path(tmp))
        path, snapshot = Path(tmp) / "chain.db", Path(tmp) / "chain-1000.db"
        rng = random.Random(7)
        with RecordStore(path) as store:
            store._db.execute("PRAGMA synchronous=OFF")
            recorder = Recorder(store, POLICY, bench.enforcer)
            verifier = Verifier(POLICY, bench.trust)
            for size in sizes:
                grow(store, recorder, bench.agent_id, rng, size)
                results.append(measure(store, verifier, size, runs))
                if size == detect_size:
                    store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    shutil.copy(path, snapshot)
                print(f"  audit cost measured at {size} records", flush=True)
        found = detection(bench, snapshot, detect_size, trials)

    out = SCRATCH if quick else RESULTS
    save_json(
        out,
        "audit_cost",
        {"runs": runs, "spot_k": SPOT_K, "verify_record_calls_per_run": SINGLES,
         "cost": results, "spot_check_detection": found},
    )  # fmt: skip
    series = {
        name: [(float(r["records"]), r[key]["mean"]) for r in results]
        for name, key in (
            ("verify one record", "verify_record_ms"),
            (f"spot check {SPOT_K}", "spot_check_ms"),
            ("verify all", "verify_all_ms"),
        )
    }
    loglog_plot(out / "audit_cost.svg", "Audit time against trace length", "records in the log",
                "milliseconds", series)  # fmt: skip

    def cell(stat: dict[str, float]) -> str:
        return f"{stat['mean']:.2f} ± {stat['std']:.2f}"

    cost_rows = [
        [r["records"], cell(r["verify_record_ms"]), cell(r["spot_check_ms"]),
         cell(r["verify_all_ms"])]
        for r in results
    ]  # fmt: skip
    detect_rows = [
        [d["tampered"], d["sampled"], f"{d['detected']}/{d['trials']}",
         f"{100 * d['detected'] / d['trials']:.1f}%", f"{100 * d['hypergeometric']:.1f}%"]
        for d in found
    ]  # fmt: skip
    return (
        f"{runs} runs per size; milliseconds, mean ± standard deviation across runs. "
        f"*verify one record* is the median of {SINGLES} random records per run.\n\n"
        + table(["Records", "Verify one record", f"Spot check k={SPOT_K}", "Verify all"], cost_rows)
        + "\nPlot: `eval/results/audit_cost.svg`.\n\n"
        f"**What a spot check notices** (log of {detect_size} records, {trials} different seeds "
        "per row). Sampling is probabilistic: it does not replace a full verification.\n\n"
        + table(
            ["Tampered", "Sampled", "Runs that detected", "Rate",
             "Expected (hypergeometric)"],
            detect_rows,
        )
        + "\nAn edited event is noticed only when that record is itself sampled, so the measured "
        "rate should match the last column up to sampling noise.\n"
    )  # fmt: skip


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="small run, written to eval/scratch")
    print(run(parser.parse_args().quick))
