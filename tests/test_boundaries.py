"""Architecture boundary: the independent auditor must not depend on enforcement code.

If the auditor imported the gateway, a bug or backdoor in the gateway could also hide
itself from verification, which would defeat element 5 of the invention.
"""

import ast
from pathlib import Path

AUDITOR_DIR = Path(__file__).resolve().parent.parent / "veritrace" / "auditor"
FORBIDDEN_PACKAGES = {"gateway", "adapter", "escalation", "dashboard"}
FORBIDDEN_MODULES = {"veritrace.record.recorder"}  # the enforcement-side writer


def _imported_modules(source: str) -> set[str]:
    """Every dotted module name the source imports (``from a.b import c`` yields a.b and a.b.c)."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def _violations(source: str) -> set[str]:
    bad: set[str] = set()
    for module in _imported_modules(source):
        parts = module.split(".")
        if parts[0] != "veritrace":
            continue
        if len(parts) > 1 and parts[1] in FORBIDDEN_PACKAGES:
            bad.add(module)
        if any(module == m or module.startswith(m + ".") for m in FORBIDDEN_MODULES):
            bad.add(module)
    return bad


def test_auditor_does_not_import_enforcement_code() -> None:
    offenders: dict[str, set[str]] = {}
    for path in AUDITOR_DIR.rglob("*.py"):
        bad = _violations(path.read_text(encoding="utf-8"))
        if bad:
            offenders[path.name] = bad
    assert not offenders, f"auditor imports forbidden code: {offenders}"


def test_boundary_checker_detects_a_violation() -> None:
    """Guard the guard: the checker must actually flag forbidden imports."""
    assert _violations("from veritrace.gateway import x")
    assert _violations("import veritrace.adapter.tokens")
    assert _violations("from veritrace.record.recorder import Recorder")
    assert _violations("from veritrace.record import recorder")
    assert _violations("import veritrace.record.recorder as r")


def test_boundary_checker_allows_the_shared_primitives() -> None:
    allowed = (
        "from veritrace.record import Record, RecordStore",
        "from veritrace.record.schema import Record",
        "from veritrace.record.signing import signature_is_valid",
        "from veritrace.pki import TrustStore",
        "from veritrace.policy import Monitor",
        "from veritrace.canon import canonical_json",
        "import json",
    )
    for source in allowed:
        assert not _violations(source), source
