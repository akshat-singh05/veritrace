"""Shared pieces of the evaluation scripts: environment capture, statistics, plots, a workbench.

Every number in docs/evaluation.md comes from a script in this folder; nothing is typed in.
"""

from __future__ import annotations

import ctypes
import json
import math
import platform
import statistics
import subprocess
import sys
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from veritrace.pki import Identity, TrustStore, cert_id  # noqa: E402
from veritrace.pki.__main__ import init_demo  # noqa: E402
from veritrace.pki.keys import load_certificate, load_named_identity  # noqa: E402

RESULTS = ROOT / "eval" / "results"
SCRATCH = ROOT / "eval" / "scratch"


class Workbench:
    """Throwaway demo keys in ``folder`` and the loaded identities."""

    def __init__(self, folder: Path) -> None:
        self.keys = folder / "keys"
        init_demo(self.keys)
        self.enforcer: Identity = load_named_identity(self.keys, "enforcer", "enforcer-1")
        self.tool: Identity = load_named_identity(self.keys, "tool", "adapter-1")
        self.approver: Identity = load_named_identity(self.keys, "approver", "approver-1")
        ids = self.keys / "identities"
        self.agent_id = cert_id(load_certificate(ids / "agent-agent-1.cert.pem"))
        self.agent: Identity = load_named_identity(self.keys, "agent", "agent-1")
        self.trust = TrustStore.from_keys_dir(self.keys)


def _ram_gib() -> float | None:
    if sys.platform != "win32":
        return None

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong) for name in "abcdefg"
        ]

    status = MemoryStatus()
    status.dwLength = ctypes.sizeof(status)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return round(status.a / 2**30, 1)


def environment() -> dict[str, Any]:
    def git(*args: str) -> str:
        done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
        return done.stdout.strip()

    return {
        "os": platform.platform(),
        "processor": platform.processor(),
        "logical_cpus": __import__("os").cpu_count(),
        "ram_gib": _ram_gib(),
        "python": platform.python_version(),
        "packages": {p: version(p) for p in ("cryptography", "pydantic", "rfc8785", "mcp")},
        "git_commit": git("rev-parse", "--short", "HEAD"),
        "uncommitted_changes": bool(git("status", "--porcelain", "--", "veritrace")),
    }


def percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q / 100 * len(ordered)) - 1)]


def across_runs(per_run: Sequence[float]) -> dict[str, float]:
    """Mean and sample standard deviation of one statistic over repeated runs."""
    return {
        "mean": statistics.fmean(per_run),
        "std": statistics.stdev(per_run) if len(per_run) > 1 else 0.0,
        "min": min(per_run),
        "max": max(per_run),
    }


def save_json(folder: Path, name: str, data: Any) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------ plots (SVG)
_DASHES = ["", "8 4", "2 3", "10 3 2 3"]


def loglog_plot(
    path: Path, title: str, x_label: str, y_label: str, series: dict[str, list[tuple[float, float]]]
) -> None:
    """A black-and-white log-log line chart, written without a plotting library."""
    w, h, left, right, top, bottom = 720, 440, 80, 30, 40, 60
    xs = [math.log10(x) for pts in series.values() for x, _ in pts]
    ys = [math.log10(y) for pts in series.values() for _, y in pts]
    x0, x1 = math.floor(min(xs)), math.ceil(max(xs))
    y0, y1 = math.floor(min(ys)), math.ceil(max(ys))

    def px(v: float) -> float:
        return left + (math.log10(v) - x0) / max(x1 - x0, 1) * (w - left - right)

    def py(v: float) -> float:
        return h - bottom - (math.log10(v) - y0) / max(y1 - y0, 1) * (h - top - bottom)

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        'font-family="sans-serif" font-size="12">',
        f'<rect width="{w}" height="{h}" fill="white"/>',
        f'<text x="{w / 2}" y="20" text-anchor="middle" font-size="14">{title}</text>',
        f'<text x="{w / 2}" y="{h - 15}" text-anchor="middle">{x_label}</text>',
        f'<text transform="translate(20 {h / 2}) rotate(-90)" text-anchor="middle">'
        f"{y_label}</text>",
    ]
    for e in range(x0, x1 + 1):
        x = px(10.0**e)
        out.append(f'<path d="M{x} {top}V{h - bottom}" stroke="#ddd"/>')
        out.append(f'<text x="{x}" y="{h - bottom + 18}" text-anchor="middle">1e{e}</text>')
    for e in range(y0, y1 + 1):
        y = py(10.0**e)
        out.append(f'<path d="M{left} {y}H{w - right}" stroke="#ddd"/>')
        out.append(f'<text x="{left - 8}" y="{y + 4}" text-anchor="end">{10.0**e:g}</text>')
    for i, (name, pts) in enumerate(series.items()):
        line = " ".join(f"{px(x):.1f},{py(y):.1f}" for x, y in pts)
        dash = _DASHES[i % len(_DASHES)]
        out.append(
            f'<polyline points="{line}" fill="none" stroke="black" stroke-width="1.6" '
            f'stroke-dasharray="{dash}"/>'
        )
        out += [f'<circle cx="{px(x):.1f}" cy="{py(y):.1f}" r="3"/>' for x, y in pts]
        ly = top + 16 + 18 * i
        out.append(
            f'<path d="M{left + 12} {ly}h34" stroke="black" stroke-width="1.6" '
            f'stroke-dasharray="{dash}"/><text x="{left + 52}" y="{ly + 4}">{name}</text>'
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join([*out, "</svg>"]) + "\n", encoding="utf-8", newline="\n")
