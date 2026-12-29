"""Latency added per tool call, in process (by component) and through MCP over stdio.

    python eval/overhead.py [--quick]

The component times are taken by wrapping the real methods while the real path runs, so the
parts and the total come from the same calls. Databases are on the local disk in the system
temp folder with PRAGMA synchronous=FULL, so storage times include the flush to disk.
"""

from __future__ import annotations

import argparse
import functools
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio
from common import RESULTS, ROOT, SCRATCH, Workbench, across_runs, percentile, save_json, table
from mcp import Client, StdioServerParameters

import veritrace.record.recorder as recorder_module
from veritrace.adapter.tool_adapter import ToolAdapter
from veritrace.gateway.interceptor import Interceptor
from veritrace.gateway.tokens import TokenIssuer
from veritrace.policy import Policy, load_policy, load_policy_file
from veritrace.record import RecordStore
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.recorder import Recorder

WARMUP = 50
COMPONENTS = ["monitor", "signing", "record storage", "token issue", "token check", "receipt"]


def timed(samples: dict[str, list[float]], name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        start = time.perf_counter_ns()
        try:
            return fn(*args, **kwargs)
        finally:
            samples[name].append((time.perf_counter_ns() - start) / 1e6)

    return wrapper


def one_run(
    bench: Workbench, folder: Path, policy: Policy, paths: list[str], calls: int
) -> dict[str, list[float]]:
    """``calls`` allowed tool calls through gateway and adapter; milliseconds per component."""
    samples: dict[str, list[float]] = {n: [] for n in [*COMPONENTS, "total"]}
    original_sign = recorder_module.sign_record
    recorder_module.sign_record = timed(samples, "signing", original_sign)  # type: ignore[assignment]
    try:
        with RecordStore(folder / "r.db") as records, ReceiptStore(folder / "a.db") as receipts:
            recorder = Recorder(records, policy, bench.enforcer)
            issuer = TokenIssuer(bench.enforcer, bench.tool.cert_id)
            gateway = Interceptor(recorder, bench.agent_id, issuer)
            adapter = ToolAdapter(bench.tool, bench.trust, receipts)
            adapter.register("read_file", lambda path: path)
            for path in paths:  # fill the monitor state before timing anything
                gateway.decide("read_file", {"path": path})
            monitor = recorder._monitor
            monitor.step = timed(samples, "monitor", monitor.step)  # type: ignore[method-assign]
            records.append = timed(samples, "record storage", records.append)  # type: ignore[method-assign]
            issuer.issue = timed(samples, "token issue", issuer.issue)  # type: ignore[method-assign]
            adapter.authorize = timed(samples, "token check", adapter.authorize)  # type: ignore[method-assign]
            adapter.complete = timed(samples, "receipt", adapter.complete)  # type: ignore[method-assign]
            for i in range(WARMUP + calls):
                args = {"path": paths[i % len(paths)]}
                start = time.perf_counter_ns()
                out = gateway.decide("read_file", args)
                adapter.execute("read_file", args, out.token)
                samples["total"].append((time.perf_counter_ns() - start) / 1e6)
    finally:
        recorder_module.sign_record = original_sign
    return {name: values[-calls:] for name, values in samples.items()}


def in_process(bench: Workbench, tmp: Path, runs: int, calls: int) -> dict[str, Any]:
    small = load_policy_file(ROOT / "eval" / "demo" / "assistant.policy")
    full = load_policy(
        "LIMIT 64\nDEFAULT DENY\nALLOW read_file()\n"
        "DENY send_email(to=$x) IF ONCE(read_file(path=$x))"
    )
    scenarios = {
        "demo policy (small state)": (small, ["workspace/a.txt"]),
        "full state (64 values of 100 chars)": (
            full,
            [f"workspace/{i:02d}-" + "x" * 87 for i in range(64)],
        ),
    }
    out: dict[str, Any] = {}
    for label, (policy, paths) in scenarios.items():
        per_run: list[dict[str, list[float]]] = []
        for run_index in range(runs):
            folder = tmp / f"{len(out)}-{run_index}"
            folder.mkdir()
            per_run.append(one_run(bench, folder, policy, paths, calls))
        parts: dict[str, Any] = {}
        for name in [*COMPONENTS, "total"]:
            parts[name] = {
                "median_ms": across_runs([statistics.median(r[name]) for r in per_run]),
                "p99_ms": across_runs([percentile(r[name], 99) for r in per_run]),
            }
        out[label] = parts
    return out


async def _time_calls(params: StdioServerParameters, calls: int) -> list[float]:
    values: list[float] = []
    with anyio.fail_after(600):
        async with Client(params) as client:
            for i in range(WARMUP + calls):
                start = time.perf_counter_ns()
                result = await client.call_tool("read_file", {"path": "workspace/a.txt"})
                values.append((time.perf_counter_ns() - start) / 1e6)
                if result.is_error:
                    raise RuntimeError(f"call {i} failed: {result.content}")
    return values[-calls:]


def over_mcp(bench: Workbench, tmp: Path, runs: int, calls: int) -> dict[str, Any]:
    py, keys = sys.executable, str(bench.keys)

    def proxy(folder: Path, *extra: str) -> list[str]:
        return [
            "-m", "veritrace.gateway", "proxy", "--keys", keys, "--enforcer", "enforcer-1",
            "--agent", "agent-1", "--policy", str(ROOT / "eval" / "demo" / "assistant.policy"),
            "--db", str(folder / "r.db"), *extra,
        ]  # fmt: skip

    tools = [py, "-m", "veritrace.gateway.demo_tools"]
    per_run: dict[str, list[list[float]]] = {}
    for run_index in range(runs):
        folder = tmp / f"mcp-{run_index}"
        folder.mkdir()
        (folder / "full").mkdir()
        guarded = [py, "-m", "veritrace.adapter.demo_server", "--keys", keys,
                   "--adapter", "adapter-1", "--db", str(folder / "a.db")]  # fmt: skip
        setups = {
            "direct (no VeriTrace)": tools[1:],
            "proxy: monitor + signed record": [*proxy(folder), "--", *tools],
            "proxy + token-checking adapter": [
                *proxy(folder / "full", "--adapter", "adapter-1"), "--", *guarded,
            ],
        }  # fmt: skip
        for label, args in setups.items():
            params = StdioServerParameters(command=py, args=args, cwd=str(ROOT))
            per_run.setdefault(label, []).append(anyio.run(_time_calls, params, calls))
    return {
        label: {
            "median_ms": across_runs([statistics.median(v) for v in values]),
            "p99_ms": across_runs([percentile(v, 99) for v in values]),
        }
        for label, values in per_run.items()
    }


def run(quick: bool = False) -> str:
    runs, calls, mcp_calls = (2, 50, 20) if quick else (5, 1000, 300)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        bench = Workbench(Path(tmp))
        local = in_process(bench, Path(tmp), runs, calls)
        mcp = over_mcp(bench, Path(tmp), runs, mcp_calls)
    out = SCRATCH if quick else RESULTS
    save_json(
        out,
        "overhead",
        {"runs": runs, "calls_per_run": calls, "mcp_calls_per_run": mcp_calls,
         "warmup": WARMUP, "in_process": local, "mcp_stdio": mcp},
    )  # fmt: skip

    def cell(stat: dict[str, float]) -> str:
        return f"{stat['mean']:.3f} ± {stat['std']:.3f}"

    text = (
        f"{runs} runs of {calls} allowed calls each, after {WARMUP} warm-up calls. Values are "
        "milliseconds, *mean ± standard deviation across runs* of each run's median and P99. "
        "The tool itself does nothing, so the total is the overhead. Component medians do not "
        "add up exactly to the total (hashing, encoding and glue are not listed).\n"
    )
    for label, parts in local.items():
        text += f"\n**In process, {label}**\n\n" + table(
            ["Component", "Median (ms)", "P99 (ms)"],
            [[n, cell(v["median_ms"]), cell(v["p99_ms"])] for n, v in parts.items()],
        )
    text += (
        f"\n**Through MCP over stdio** ({runs} runs of {mcp_calls} calls; real processes)\n\n"
        + table(
            ["Setup", "Median (ms)", "P99 (ms)"],
            [[n, cell(v["median_ms"]), cell(v["p99_ms"])] for n, v in mcp.items()],
        )
    )
    return text


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="small run, written to eval/scratch")
    print(run(parser.parse_args().quick))
