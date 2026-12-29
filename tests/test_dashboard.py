"""The demo dashboard (Phase 9): scenarios, approvals, auditor panel and its guards."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from veritrace.dashboard.__main__ import main
from veritrace.dashboard.app import create_app
from veritrace.dashboard.world import DemoWorld

TOKEN = "test-token"


class Dash:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.auth = {"X-VeriTrace-Token": TOKEN}

    def get(self) -> dict[str, Any]:
        response = self.client.get("/api/state", headers=self.auth)
        assert response.status_code == 200, response.text
        return response.json()

    def post(self, path: str, body: object = None, code: int = 200) -> Any:
        response = self.client.post(f"/api/{path}", json=body or {}, headers=self.auth)
        assert response.status_code == code, response.text
        return response.json()

    def scenario(self, name: str) -> list[tuple[str, bool]]:
        return [(s["verdict"], s["executed"]) for s in self.post(f"scenario/{name}")]

    def audit(self, check: str, **extra: int) -> dict[str, Any]:
        return self.post("audit", {"check": check, **extra})


@pytest.fixture
def dash(tmp_path: Path) -> Iterator[Dash]:
    world = DemoWorld(tmp_path / "data")
    with TestClient(create_app(world, TOKEN)) as client:
        yield Dash(client)
    world.close()


def test_page_is_served_with_a_content_policy(dash: Dash) -> None:
    page = dash.client.get("/")
    assert page.status_code == 200 and "VeriTrace demo" in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert TOKEN not in page.text
    assert "innerHTML" not in page.text  # arguments are shown as text only


@pytest.mark.parametrize("headers", [{}, {"X-VeriTrace-Token": "wrong"}])
def test_api_needs_the_session_token(dash: Dash, headers: dict[str, str]) -> None:
    for method, path in (("get", "state"), ("post", "scenario/normal"), ("post", "approve/x")):
        response = dash.client.request(method, f"/api/{path}", headers=headers)
        assert response.status_code == 401
    assert dash.get()["total"] == 0


def test_other_host_names_are_refused(dash: Dash) -> None:
    response = dash.client.get("/api/state", headers={**dash.auth, "host": "evil.test"})
    assert response.status_code == 400


def test_scenarios_show_the_real_verdicts(dash: Dash) -> None:
    assert dash.scenario("normal") == [("ALLOW", True)] * 3
    assert dash.scenario("exfiltration") == [("ALLOW", True), ("DENY", False)]
    assert dash.scenario("bypass") == [
        ("REFUSED", False),
        ("REFUSED", False),
        ("ALLOW", True),
        ("REFUSED", False),
    ]
    state = dash.get()
    assert state["total"] == 6 and [r["verdict"] for r in state["records"]].count("DENY") == 1


def test_approval_queue_and_links(dash: Dash) -> None:
    assert dash.scenario("payment") == [("ESCALATE", False)]
    (pending,) = dash.get()["pending"]
    assert pending["tool"] == "pay" and pending["args"]["amount"] == 500
    (retry,) = dash.post(f"approve/{pending['id']}")
    assert retry["verdict"] == "ALLOW" and retry["executed"]
    state = dash.get()
    assert state["pending"] == []
    assert state["links"] == [{"approval": 1, "escalate": 0, "unlocked": 2}]
    dash.post(f"approve/{pending['id']}", code=409)
    dash.scenario("payment")
    (again,) = dash.get()["pending"]
    dash.post(f"reject/{again['id']}")
    dash.post(f"reject/{again['id']}", code=409)


def test_auditor_panel(dash: Dash) -> None:
    dash.scenario("normal")
    assert dash.post("anchor")["batches"] == 1
    assert dash.get()["anchored"] == 3
    for check in ("verify-all", "match-receipts", "verify-anchors", "spot-check"):
        assert dash.audit(check, sample=2, seed=3)["ok"], check
    assert dash.audit("verify-record", seq=1)["ok"]
    assert not dash.audit("verify-record", seq=99)["ok"]
    dash.post("audit", {"check": "nope"}, code=404)
    dash.post("audit", {"check": "verify-record"}, code=404)


def test_tampering_is_shown_on_a_copy_and_leaves_the_log_intact(dash: Dash) -> None:
    assert dash.post("tamper/delete")["reports"] == {}  # nothing to damage yet
    dash.scenario("normal")
    dash.post("anchor")
    for attack in ("delete", "edit"):
        result = dash.post(f"tamper/{attack}")
        assert not result["reports"]["verify-all"]["ok"], result
    assert not dash.post("tamper/delete")["reports"]["match-receipts"]["ok"]
    assert dash.audit("verify-all")["ok"] and dash.get()["total"] == 3
    dash.post("tamper/burn", code=404)
    dash.post("scenario/nope", code=404)


def test_new_session_starts_empty_and_keeps_old_logs(dash: Dash, tmp_path: Path) -> None:
    dash.scenario("normal")
    dash.post("reset")
    state = dash.get()
    assert state["total"] == 0 and state["session"] == "session-2"
    assert (tmp_path / "data" / "session-1" / "records.db").exists()


def test_command_line_prints_the_token_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: served.update(kwargs))
    monkeypatch.setenv("VERITRACE_DASHBOARD_TOKEN", "abc")
    main(["--data", str(tmp_path), "--port", "9999"])
    assert "http://127.0.0.1:9999/#token=abc" in capsys.readouterr().out
    assert served["host"] == "127.0.0.1"
