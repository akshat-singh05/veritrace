"""Local certificate authority and key loading for enforcer, agents, tools, approvers.

Role in the invention: binds signatures to identities (enforcer_cert_id,
agent_cert_id). Keys are loaded from ./keys (gitignored), never hardcoded.
Implemented in Phase 2.
"""

from veritrace.pki.ca import LocalCA
from veritrace.pki.identity import (
    ROLE_AGENT,
    ROLE_APPROVER,
    ROLE_CA,
    ROLE_ENFORCER,
    ROLE_TOOL,
    Identity,
    PkiError,
    cert_id,
)
from veritrace.pki.keys import load_ca, load_identity, save_identity
from veritrace.pki.trust import TrustError, TrustStore

__all__ = [
    "ROLE_AGENT",
    "ROLE_APPROVER",
    "ROLE_CA",
    "ROLE_ENFORCER",
    "ROLE_TOOL",
    "Identity",
    "LocalCA",
    "PkiError",
    "TrustError",
    "TrustStore",
    "cert_id",
    "load_ca",
    "load_identity",
    "save_identity",
]
