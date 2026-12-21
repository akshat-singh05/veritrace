"""Architecture boundary: the independent auditor must not depend on enforcement code.

If the auditor imported the gateway, a bug or backdoor in the gateway could also hide
itself from verification, which would defeat element 5 of the invention.
"""

import ast
from pathlib import Path

AUDITOR_DIR = Path(__file__).resolve().parent.parent / "veritrace" / "auditor"
FORBIDDEN = {"gateway", "adapter", "escalation", "dashboard"}


def _imported_veritrace_subpackages(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "veritrace" and len(parts) > 1:
                    found.add(parts[1])
        elif isinstance(node, ast.ImportFrom) and node.module:
            parts = node.module.split(".")
            if node.level == 0 and parts[0] == "veritrace" and len(parts) > 1:
                found.add(parts[1])
            elif node.level == 0 and parts == ["veritrace"]:
                found.update(alias.name for alias in node.names)
    return found


def test_auditor_does_not_import_enforcement_packages() -> None:
    offenders: dict[str, set[str]] = {}
    for path in AUDITOR_DIR.rglob("*.py"):
        bad = _imported_veritrace_subpackages(path.read_text(encoding="utf-8")) & FORBIDDEN
        if bad:
            offenders[path.name] = bad
    assert not offenders, f"auditor imports forbidden packages: {offenders}"


def test_boundary_checker_detects_a_violation() -> None:
    """Guard the guard: the checker must actually flag a forbidden import."""
    assert "gateway" in _imported_veritrace_subpackages("from veritrace.gateway import x")
    assert "adapter" in _imported_veritrace_subpackages("import veritrace.adapter.tokens")
    allowed = _imported_veritrace_subpackages("from veritrace.record import Record")
    assert allowed == {"record"}
    assert not allowed & FORBIDDEN
