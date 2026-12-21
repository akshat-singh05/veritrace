"""Fail-closed interceptor core, MCP proxy and agent-framework hooks.

Role in the invention: sits between the LLM agent and its tools; every tool call is
decided here before any effect. Any failure (monitor, signer, store) blocks the call.
Implemented in Phase 3.
"""
