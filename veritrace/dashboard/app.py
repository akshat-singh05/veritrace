"""The dashboard's HTTP API (FastAPI) and its single page.

Role in the invention: shows the live decisions, the approval queue (element 4) and the
auditor (element 5). Approving signs with the approver's key, so the API is guarded: every
``/api`` request needs the session token printed at start-up, and only local host names are
served (which also stops DNS rebinding from a web page in the same browser).
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from veritrace.dashboard.world import DemoWorld
from veritrace.escalation.service import ApprovalError

PAGE = Path(__file__).with_name("static") / "index.html"
LOCAL_HOSTS = ["127.0.0.1", "localhost", "testserver"]
TOKEN_HEADER = "x-veritrace-token"
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


class AuditRequest(BaseModel):
    check: str
    seq: int | None = None
    sample: int = 10
    seed: int = 1


def create_app(world: DemoWorld, token: str) -> FastAPI:
    app = FastAPI(title="VeriTrace demo", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)

    def authorised(x_veritrace_token: Annotated[str, Header()] = "") -> None:
        if not secrets.compare_digest(x_veritrace_token.encode(), token.encode()):
            raise HTTPException(401, "missing or wrong session token")

    guard = [Depends(authorised)]

    @app.get("/")
    def page() -> FileResponse:
        return FileResponse(PAGE, media_type="text/html", headers=SECURITY_HEADERS)

    @app.get("/api/state", dependencies=guard)
    def state() -> dict[str, Any]:
        return world.run(world.state)

    @app.post("/api/scenario/{name}", dependencies=guard)
    def scenario(name: str) -> list[dict[str, Any]]:
        try:
            return world.run(world.scenario, name)
        except KeyError as exc:
            raise HTTPException(404, "unknown scenario") from exc

    @app.post("/api/approve/{request_id}", dependencies=guard)
    def approve(request_id: str) -> list[dict[str, Any]]:
        try:
            return world.run(world.approve, request_id)
        except ApprovalError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/reject/{request_id}", dependencies=guard)
    def reject(request_id: str) -> dict[str, str]:
        try:
            world.run(world.reject, request_id)
        except ApprovalError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"rejected": request_id}

    @app.post("/api/anchor", dependencies=guard)
    def anchor() -> dict[str, int]:
        return {"batches": world.run(world.anchor)}

    @app.post("/api/audit", dependencies=guard)
    def audit(body: AuditRequest) -> dict[str, Any]:
        try:
            return world.run(world.audit, body.check, body.seq, body.sample, body.seed)
        except KeyError as exc:
            raise HTTPException(404, "unknown check") from exc

    @app.post("/api/tamper/{attack}", dependencies=guard)
    def tamper(attack: str) -> dict[str, Any]:
        try:
            return world.run(world.tamper, attack)
        except KeyError as exc:
            raise HTTPException(404, "unknown attack") from exc

    @app.post("/api/reset", dependencies=guard)
    def reset() -> dict[str, str]:
        world.run(world.reset)
        return {"status": "new session"}

    return app
