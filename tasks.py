"""Cross-platform task runner (invoke). Works the same in PowerShell and on Linux.

Usage:  python -m invoke --list      |      python -m invoke check
"""

from invoke import Context, task


@task
def lint(c: Context) -> None:
    """Static lint (ruff)."""
    c.run("python -m ruff check .", pty=False)


@task
def fmt(c: Context) -> None:
    """Auto-format (ruff)."""
    c.run("python -m ruff format .", pty=False)
    c.run("python -m ruff check --fix .", pty=False)


@task
def typecheck(c: Context) -> None:
    """Type check the core package (mypy strict)."""
    c.run("python -m mypy", pty=False)


@task
def test(c: Context) -> None:
    """Run the test suite with coverage."""
    c.run("python -m pytest -q --cov --cov-report=term-missing", pty=False)


@task
def keys(c, force=False):
    """Generate DEMO keys under ./keys (git-ignored). Use --force to replace existing ones."""
    c.run("python -m veritrace.pki init-demo" + (" --force" if force else ""), pty=False)


@task
def evaluate(c, quick=False):
    """Regenerate docs/evaluation.md (tens of minutes; --quick for a smoke test)."""
    c.run("python eval/run_all.py" + (" --quick" if quick else ""), pty=False)


@task(pre=[lint, typecheck, test])
def check(c: Context) -> None:
    """Everything CI runs, in the same order (minus the format check)."""
