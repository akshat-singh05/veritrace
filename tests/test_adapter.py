"""Execution-bound tokens, the tool adapter and receipts (Phase 4 acceptance)."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp import Client, StdioServerParameters

from veritrace.adapter.mcp_server import (
    RECEIPT_META,
    REFUSED_META,
    TOKEN_META,
    build_guarded_server,
)
from veritrace.adapter.tool_adapter import MAX_TTL_MS, Refused, ToolAdapter, result_digest
from veritrace.gateway.demo_tools import build_demo_server
from veritrace.gateway.interceptor import Interceptor
from veritrace.gateway.mcp_proxy import build_proxy
from veritrace.gateway.tokens import TokenIssuer
from veritrace.pki import LocalCA
from veritrace.pki.__main__ import init_demo
from veritrace.policy import load_policy_file
from veritrace.policy.arguments import ArgumentError, raw_arguments_digest
from veritrace.record import RecordStore
from veritrace.record.capability import (
    Receipt,
    receipt_signature_is_valid,
    sign_token,
    token_signature_is_valid,
)
from veritrace.record.receipt_store import ReceiptStore
from veritrace.record.recorder import Recorder
from veritrace.record.store import StoreError

from .conftest import ROOT, World, make_clock

DEMO_POLICY = ROOT / "eval" / "demo" / "assistant.policy"
ARGS = {"path": "workspace/a.txt"}


class Rig:
    """Gateway and tool adapter over real stores, sharing only signed messages."""

    def __init__(self, world: World, tmp_path: Path) -> None:
        self.world = world
        self.records = RecordStore(tmp_path / "records.db")
        self.receipts = ReceiptStore(tmp_path / "adapter.db")
        policy = load_policy_file(DEMO_POLICY)
        self.issuer = TokenIssuer(world.enforcer, world.tool.cert_id)
        recorder = Recorder(self.records, policy, world.enforcer, clock=make_clock())
        self.gateway = Interceptor(recorder, world.agent.cert_id, self.issuer)
        self.adapter = ToolAdapter(world.tool, world.trust, self.receipts)
        self.ran: list[str] = []
        self.adapter.register("read_file", lambda path: self.ran.append(path) or f"<{path}>")
        self.adapter.register("list_files", lambda directory: self.ran.append(directory))

    def token(self, tool: str = "read_file", args: dict[str, Any] | None = None) -> dict[str, Any]:
        out = self.gateway.decide(tool, args or ARGS)
        assert out.allowed and out.token is not None, out
        return out.token

    def receipt_list(self) -> list[Receipt]:
        return [Receipt.model_validate(json.loads(b)) for b in self.receipts.iter_raw()]

    def close(self) -> None:
        self.records.close()
        self.receipts.close()


@pytest.fixture
def rig(world: World, tmp_path: Path):  # type: ignore[no-untyped-def]
    r = Rig(world, tmp_path)
    yield r
    r.close()


def refused(rig: Rig, code: str, tool: str, args: dict[str, Any], token: object) -> None:
    before = list(rig.ran)
    with pytest.raises(Refused) as info:
        rig.adapter.execute(tool, args, token)
    assert info.value.code == code, info.value
    assert rig.ran == before  # nothing executed


def test_valid_token_executes_once_with_one_record_and_one_receipt(rig: Rig) -> None:
    token = rig.token()
    result, receipt = rig.adapter.execute("read_file", ARGS, token)
    assert result == "<workspace/a.txt>" and rig.ran == ["workspace/a.txt"]
    assert rig.records.count() == 1 and rig.receipt_list() == [receipt]
    tip = rig.records.tip()
    assert tip is not None
    record = json.loads(tip.record_bytes)
    assert receipt.record_hash == tip.record_hash and receipt.seq == record["seq"]
    assert receipt.event_digest == record["event_digest"] and receipt.status == "ok"
    assert receipt_signature_is_valid(receipt, rig.world.tool.public_key)
    assert receipt.result_digest == result_digest(result)


def test_direct_call_without_a_token_is_refused(rig: Rig) -> None:
    refused(rig, "no_token", "read_file", ARGS, None)
    assert rig.receipt_list() == []


def test_replayed_token_is_refused_even_after_restart(
    rig: Rig, world: World, tmp_path: Path
) -> None:
    token = rig.token()
    rig.adapter.execute("read_file", ARGS, token)
    refused(rig, "replay", "read_file", ARGS, token)
    with ReceiptStore(tmp_path / "adapter.db") as reopened:
        fresh = ToolAdapter(world.tool, world.trust, reopened)
        fresh.register("read_file", lambda path: path)
        with pytest.raises(Refused, match="replay"):
            fresh.execute("read_file", ARGS, token)


def test_second_token_for_the_same_record_is_refused(rig: Rig) -> None:
    token = rig.token()
    rig.adapter.execute("read_file", ARGS, token)
    fields = {k: v for k, v in token.items() if k != "signature"}
    twin = sign_token({**fields, "nonce": "ab" * 16}, rig.world.enforcer).to_dict()
    refused(rig, "replay", "read_file", ARGS, twin)


def test_token_for_different_arguments_or_tool_is_refused(rig: Rig) -> None:
    token = rig.token()
    refused(rig, "wrong_arguments", "read_file", {"path": "workspace/secret"}, token)
    refused(rig, "wrong_arguments", "read_file", {**ARGS, "extra": 1}, token)
    refused(rig, "wrong_tool", "list_files", ARGS, token)
    rig.adapter.execute("read_file", ARGS, token)  # the refusals did not burn it


def test_raw_types_are_bound_not_just_the_mapped_values() -> None:
    assert raw_arguments_digest({"f": True}) != raw_arguments_digest({"f": "true"})
    for bad in ({"x": float("nan")}, {"x": 2**60}, {"x": object()}):
        with pytest.raises(ArgumentError):
            raw_arguments_digest(bad)


def test_tampered_forged_and_foreign_tokens_are_refused(rig: Rig) -> None:
    token = rig.token()
    fields = {k: v for k, v in token.items() if k != "signature"}
    refused(rig, "bad_signature", "read_file", ARGS, {**token, "seq": 7})
    outsider = LocalCA.create().issue("enforcer", "evil")
    forged = sign_token({**fields, "enforcer_cert_id": outsider.cert_id}, outsider).to_dict()
    refused(rig, "untrusted_signer", "read_file", ARGS, forged)
    impostor = sign_token(fields, outsider).to_dict()
    refused(rig, "bad_signature", "read_file", ARGS, impostor)
    agent_signed = sign_token(
        {**fields, "enforcer_cert_id": rig.world.agent.cert_id}, rig.world.agent
    ).to_dict()
    refused(rig, "untrusted_signer", "read_file", ARGS, agent_signed)
    refused(rig, "malformed_token", "read_file", ARGS, {"not": "a token"})
    refused(rig, "malformed_token", "read_file", ARGS, "string")


def test_audience_expiry_future_and_long_lived_tokens(rig: Rig) -> None:
    token = rig.token()
    fields = {k: v for k, v in token.items() if k != "signature"}

    def signed(**over: Any) -> dict[str, Any]:
        return sign_token({**fields, **over}, rig.world.enforcer).to_dict()

    now = fields["issued_at"]
    refused(rig, "wrong_audience", "read_file", ARGS, signed(audience="0" * 64))
    refused(rig, "expired", "read_file", ARGS, signed(issued_at=now - 60_000, expires_at=now - 1))
    refused(
        rig, "not_yet_valid", "read_file", ARGS,
        signed(issued_at=now + 60_000, expires_at=now + 90_000),
    )  # fmt: skip
    refused(rig, "ttl_too_long", "read_file", ARGS, signed(expires_at=now + MAX_TTL_MS + 1))


def test_unregistered_tool_and_internal_errors_fail_closed(rig: Rig) -> None:
    token = rig.token("list_files", {"directory": "workspace/x"})
    del rig.adapter._tools["list_files"]
    refused(rig, "unknown_tool", "list_files", {"directory": "workspace/x"}, token)
    token = rig.token()
    rig.receipts.close()  # claim cannot be written: must not execute
    refused(rig, "adapter_error", "read_file", ARGS, token)


def test_failing_tool_is_receipted_as_error_and_cannot_be_retried(rig: Rig) -> None:
    def boom(path: str) -> None:
        raise RuntimeError("disk")

    rig.adapter.register("read_file", boom)
    token = rig.token()
    with pytest.raises(RuntimeError):
        rig.adapter.execute("read_file", ARGS, token)
    assert [r.status for r in rig.receipt_list()] == ["error"]
    refused(rig, "replay", "read_file", ARGS, token)


def test_token_is_issued_only_for_allow_and_signature_is_domain_separated(rig: Rig) -> None:
    denied = rig.gateway.decide("delete_all", {})
    assert not denied.allowed and denied.token is None
    token = rig.token()
    fields = {k: v for k, v in token.items() if k != "signature"}
    from veritrace.record.capability import Token

    as_record_sig = rig.world.enforcer.sign(b"veritrace/record/v1\n" + json.dumps(fields).encode())
    swapped = Token.model_validate({**fields, "signature": as_record_sig.hex()})
    assert not token_signature_is_valid(swapped, rig.world.enforcer.public_key)


def test_token_failure_blocks_the_call(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("hsm gone")

    monkeypatch.setattr(rig.issuer, "issue", boom)
    out = rig.gateway.decide("read_file", ARGS)
    assert not out.allowed and out.token is None and out.verdict is None


def test_receipt_store_is_append_only_and_read_only_mode(rig: Rig, tmp_path: Path) -> None:
    rig.adapter.execute("read_file", ARGS, rig.token())
    raw = sqlite3.connect(tmp_path / "adapter.db")
    for sql in ("DELETE FROM receipts", "UPDATE claims SET nonce='x'", "DELETE FROM claims"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            raw.execute(sql)
    raw.close()
    with ReceiptStore(tmp_path / "adapter.db", read_only=True) as ro:
        assert len(list(ro.iter_raw())) == 1
        with pytest.raises(StoreError):
            ro.claim("a" * 64, "b" * 32, 1)
    with pytest.raises(StoreError):
        ReceiptStore(tmp_path / "missing.db", read_only=True)


def test_adapter_needs_a_tool_identity(rig: Rig, world: World) -> None:
    with pytest.raises(ValueError):
        ToolAdapter(world.agent, world.trust, rig.receipts)


# ------------------------------------------------------------------------ over MCP
def test_mcp_path_token_reaches_the_adapter_and_receipt_returns(rig: Rig) -> None:
    async def scenario() -> None:
        async with Client(build_demo_server()) as inner:
            guarded = build_guarded_server(rig.adapter, inner, ["read_file"])
            async with Client(guarded) as direct:
                assert [t.name for t in (await direct.list_tools()).tools] == ["read_file"]
                naked = await direct.call_tool("read_file", ARGS)
                assert naked.is_error and naked.meta[REFUSED_META] == "no_token"
                async with Client(build_proxy(direct, rig.gateway)) as agent:
                    ok = await agent.call_tool("read_file", ARGS)
                    assert not ok.is_error, ok
                    receipt = Receipt.model_validate(ok.meta[RECEIPT_META])
                    assert receipt.seq == 0 and rig.receipt_list() == [receipt]
                    # A token the agent supplies itself is never forwarded by the proxy.
                    stolen: Any = {TOKEN_META: rig.token()}
                    again = await agent.call_tool("read_file", ARGS, meta=stolen)
                    assert not again.is_error
                    assert [r.seq for r in rig.receipt_list()] == [0, 2]
                replay: Any = {TOKEN_META: rig.token()}
                first = await direct.call_tool("read_file", ARGS, meta=replay)
                second = await direct.call_tool("read_file", ARGS, meta=replay)
                assert not first.is_error and second.meta[REFUSED_META] == "replay"

    anyio.run(scenario)


def test_real_processes_proxy_and_guarded_tool_server(tmp_path: Path) -> None:
    keys = tmp_path / "keys"
    init_demo(keys)
    guarded = [
        "-m", "veritrace.adapter.demo_server", "--keys", str(keys),
        "--adapter", "adapter-1", "--db", str(tmp_path / "adapter.db"),
    ]  # fmt: skip
    proxied = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m", "veritrace.gateway", "proxy", "--keys", str(keys),
            "--enforcer", "enforcer-1", "--agent", "agent-1", "--adapter", "adapter-1",
            "--policy", str(DEMO_POLICY), "--db", str(tmp_path / "records.db"),
            "--", sys.executable, *guarded,
        ],
        cwd=str(ROOT),
    )  # fmt: skip
    bypass = StdioServerParameters(command=sys.executable, args=guarded, cwd=str(ROOT))

    async def scenario() -> None:
        with anyio.fail_after(90):
            async with Client(proxied) as agent:
                ok = await agent.call_tool("read_file", ARGS)
                assert not ok.is_error and RECEIPT_META in ok.meta
            async with Client(bypass) as attacker:
                refusal = await attacker.call_tool("read_file", ARGS)
                assert refusal.is_error and refusal.meta[REFUSED_META] == "no_token"

    anyio.run(scenario)
    with ReceiptStore(tmp_path / "adapter.db", read_only=True) as store:
        assert len(list(store.iter_raw())) == 1


def test_demo_server_starts_and_stops_in_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run the server entry point with a stdin that is already closed, so it serves and exits."""
    from contextlib import asynccontextmanager

    from veritrace.adapter import demo_server

    @asynccontextmanager
    async def closed_stdio():  # type: ignore[no-untyped-def]
        send_in, receive_in = anyio.create_memory_object_stream[Any](1)
        send_out, receive_out = anyio.create_memory_object_stream[Any](8)
        send_in.close()
        async with receive_in, send_out, receive_out:
            yield receive_in, send_out

    monkeypatch.setattr(demo_server, "stdio_server", closed_stdio)
    keys = tmp_path / "keys"
    init_demo(keys)
    demo_server.main(
        ["--keys", str(keys), "--adapter", "adapter-1", "--db", str(tmp_path / "a.db")]
    )
    assert (tmp_path / "a.db").exists()
