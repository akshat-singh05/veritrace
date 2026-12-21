"""Independent verifier (CLI): verify-all, verify-record, spot-check, match-receipts.

Role in the invention (element 5): re-checks decisions without trusting the gateway.
Boundary rule: must not import gateway, adapter, escalation or dashboard; it may use
only policy (the pure transition function), record, pki and anchor. Enforced by
tests/test_boundaries.py. The record verifier is implemented in Phase 2; the CLI,
spot-check and receipt matching follow in Phase 6.
"""

from veritrace.auditor.verifier import Finding, Report, Verifier

__all__ = ["Finding", "Report", "Verifier"]
