"""State-committed signed audit record: schema, JCS canonicalization, hashing, chain.

Role in the invention (element 2, and shared schema for elements 3 and 5): each record
commits to previous state, event, policy, verdict and next state. Token and receipt
schemas also live here so the auditor can use them without importing enforcement code.
Implemented in Phase 2.
"""
