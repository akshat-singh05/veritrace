"""Local certificate authority and key loading for enforcer, agents, tools, approvers.

Role in the invention: binds signatures to identities (enforcer_cert_id,
agent_cert_id). Keys are loaded from ./keys (gitignored), never hardcoded.
Implemented in Phase 2.
"""
