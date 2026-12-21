"""Phase 0 smoke test: the skeleton imports and every package documents its role."""

import importlib

import pytest

import veritrace

SUBPACKAGES = [
    "policy",
    "record",
    "pki",
    "gateway",
    "adapter",
    "escalation",
    "anchor",
    "auditor",
    "dashboard",
]


def test_version_present() -> None:
    assert veritrace.__version__


@pytest.mark.parametrize("name", SUBPACKAGES)
def test_subpackage_imports_and_has_docstring(name: str) -> None:
    mod = importlib.import_module(f"veritrace.{name}")
    assert mod.__doc__ and "Role in the invention" in mod.__doc__
