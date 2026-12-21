"""Independent verifier (CLI): verify-all, verify-record, spot-check, match-receipts.

Role in the invention (element 5): re-checks decisions without trusting the gateway.
Boundary rule: must not import gateway, adapter, escalation or dashboard; it may use
only policy (the pure transition function), record, pki and anchor. Enforced by
tests/test_boundaries.py. Implemented in Phase 6.
"""
