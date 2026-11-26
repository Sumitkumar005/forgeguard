"""ForgeGuard control-plane API.

  /api/v1/*      agent-facing (hooks, MCP proxy)          auth: FG_AGENT_TOKEN
  /api/*         dashboard (events, approvals, policy)    auth: FG_ADMIN_TOKEN
  /api/public/*  attack simulator + policy playground     no auth, no persistence
"""

from __future__ import annotations

import asyncio
import hmac
import json
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from forgeguard import __version__
from forgeguard.engine import (
    FIXTURES, Engine, PackageResolver, PolicyError, SessionContext, ToolCall, default_policy, default_policy_yaml,
    load_policy,
)

from forgeguard.agent.github import GitHubError
from forgeguard.agent.runner import ACTIVE, RunManager

from .config import Settings
from .db import init_db, make_engine
from .service import Gateway
from .simulator import list_scenarios, run_scenario


# ------------------------------------------------------------------ schemas
class CheckIn(BaseModel):
    agent: str = Field(default="unknown", max_length=100)
    session_id: str = Field(default="default", max_length=200)
    tool: str = Field(max_length=255)
    input: dict[str, Any] = Field(default_factory=dict)
    cwd: str | None = Field(default=None, max_length=1000)
    capability: str | None = None


class ObserveIn(BaseModel):
    agent: str = "unknown"
    session_id: str = "default"
    tool: str
    input: dict[str, Any] = Field(default_factory=dict)
    output: str = Field(default="", max_length=2_000_000)
    cwd: str | None = None


class ToolsIn(BaseModel):
    agent: str = "mcp-proxy"
    session_id: str = "default"
    server: str
    tools: list[dict[str, Any]]


class DecideIn(BaseModel):
    approve: bool
    by: str = "dashboard"


class PolicyIn(BaseModel):
    yaml: str = Field(max_length=200_000)
    note: str = ""
    activate: bool = True


class ModeIn(BaseModel):
    mode: str = Field(pattern="^(block|audit)$")


class GrantIn(BaseModel):
    label: str = Field(max_length=200)
    tools: list[str] = Field(default_factory=lambda: ["*"])
    paths: list[str] = Field(default_factory=lambda: ["**"])
    hosts: list[str] = Field(default_factory=list)
    ttl_minutes: int | None = Field(default=60, ge=1, le=60 * 24 * 30)


class GenerateIn(BaseModel):
    hours: int = Field(default=168, ge=1, le=24 * 90)
    sessions: list[str] | None = None


class PlaygroundIn(BaseModel):
    tool: str
    input: dict[str, Any] = Field(default_factory=dict)
    tainted: bool = False
    policy_yaml: str | None = Field(default=None, max_length=200_000)
    cwd: str | None = "/workspace/app"


class RunIn(BaseModel):
    issue: str = Field(max_length=500, description="GitHub issue URL or owner/repo#123")


class SimulateIn(BaseModel):
    scenario: str
    mode: str = Field(default="block", pattern="^(block|audit)$")
    policy_yaml: str | None = Field(default=None, max_length=200_000)


async def _orphaned_runs(sm) -> None:
    from sqlalchemy import update as sql_update

    from .db import RunRow

    async with sm() as s:
        await s.execute(sql_update(RunRow).where(RunRow.status.in_(list(ACTIVE))).values(
            status="failed", error="gateway restarted while the run was in progress"))
        await s.commit()


# --------------------------------------------------------------------- app
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = make_engine(settings.database_url, settings.connect_args)
        sm = await init_db(engine)
        gw = Gateway(sm, settings)
        await gw.load_active_policy()
        app.state.gw = gw
        app.state.runs = RunManager(gw, settings)
        await _orphaned_runs(sm)
        yield
        await engine.dispose()

    app = FastAPI(title="ForgeGuard", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"], allow_headers=["*"],
        allow_credentials=False,
    )

    def gw(request: Request) -> Gateway:
        return request.app.state.gw

    def _token(request: Request) -> str:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return request.query_params.get("token", "")

    def require_admin(request: Request) -> None:
        if settings.admin_token and not hmac.compare_digest(_token(request), settings.admin_token):
            raise HTTPException(401, "admin token required")

    def require_agent(request: Request) -> None:
        tok = _token(request)
        ok = [t for t in (settings.agent_token, settings.admin_token) if t]
        if ok and not any(hmac.compare_digest(tok, t) for t in ok):
            raise HTTPException(401, "agent token required")

    admin = [Depends(require_admin)]
    agent = [Depends(require_agent)]

    # ------------------------------------------------------------ public
    @app.get("/api/health")
    async def health(request: Request):
        g = gw(request)
        return {"ok": True, "version": __version__, "policy": g.policy.name, "mode": g.policy.mode,
                "auth": {"admin": bool(settings.admin_token), "agent": bool(settings.agent_token)},
                "database": settings.database_url.split(":", 1)[0]}

    @app.get("/api/auth/check", dependencies=admin)
    async def auth_check():
        return {"ok": True}

    @app.get("/api/public/scenarios")
    async def scenarios():
        return list_scenarios()

    @app.post("/api/public/simulate")
    async def simulate(body: SimulateIn):
        try:
            policy = load_policy(body.policy_yaml) if body.policy_yaml else None
            return await asyncio.to_thread(run_scenario, body.scenario, body.mode, policy)
        except PolicyError as e:
            raise HTTPException(422, str(e))
        except KeyError:
            raise HTTPException(404, "unknown scenario")

    @app.post("/api/public/evaluate")
    async def playground(body: PlaygroundIn):
        try:
            policy = load_policy(body.policy_yaml) if body.policy_yaml else default_policy()
        except PolicyError as e:
            raise HTTPException(422, str(e))
        eng = Engine(policy, PackageResolver(live=False, snapshot=FIXTURES))
        ev = await asyncio.to_thread(eng.evaluate, ToolCall(body.tool, body.input, "playground", "pg", body.cwd),
                                     SessionContext(tainted=body.tainted))
        return ev.to_dict()

    @app.get("/api/public/default-policy")
    async def default_policy_text():
        return {"yaml": default_policy_yaml()}

    @app.post("/api/public/validate")
    async def validate(body: PolicyIn):
        try:
            p = load_policy(body.yaml)
            return {"ok": True, "name": p.name, "mode": p.mode}
        except PolicyError as e:
            return {"ok": False, "error": str(e)}

    # ------------------------------------------------------------- agent
    @app.post("/api/v1/check", dependencies=agent)
    async def check(body: CheckIn, request: Request):
        return await gw(request).check(body.agent, body.session_id, body.tool, body.input, body.cwd, body.capability)

    @app.post("/api/v1/observe", dependencies=agent)
    async def observe(body: ObserveIn, request: Request):
        return await gw(request).observe(body.agent, body.session_id, body.tool, body.input, body.output, body.cwd)

    @app.post("/api/v1/tools", dependencies=agent)
    async def tools(body: ToolsIn, request: Request):
        return {"tools": await gw(request).inspect_tools(body.agent, body.session_id, body.server, body.tools)}

    @app.get("/api/v1/approvals/{aid}/wait", dependencies=agent)
    async def wait(aid: str, request: Request, timeout: float = Query(25, ge=0, le=55)):
        return await gw(request).wait_approval(aid, timeout)

    @app.get("/api/v1/policy", dependencies=agent)
    async def active_policy_for_agent(request: Request):
        g = gw(request)
        return {"id": g.policy_id, "name": g.policy.name, "mode": g.policy.mode}

    # ------------------------------------------------------------- admin
    @app.get("/api/overview", dependencies=admin)
    async def overview(request: Request):
        return await gw(request).overview()

    @app.get("/api/events", dependencies=admin)
    async def events(request: Request, session: str | None = None, verdict: str | None = None,
                     limit: int = Query(100, ge=1, le=500), before: int | None = None):
        return await gw(request).list_events(session, verdict, limit, before)

    @app.get("/api/stream", dependencies=admin)
    async def stream(request: Request):
        g = gw(request)

        async def gen():
            yield "retry: 3000\n\n"
            sub = g.bus.subscribe()
            nxt = asyncio.ensure_future(sub.__anext__())
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    done, _ = await asyncio.wait({nxt}, timeout=15)
                    if nxt in done:
                        yield f"data: {json.dumps(nxt.result(), default=str)}\n\n"
                        nxt = asyncio.ensure_future(sub.__anext__())
                    else:
                        yield f": ping {int(time.time())}\n\n"
            finally:
                nxt.cancel()
                await sub.aclose()

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/sessions", dependencies=admin)
    async def sessions(request: Request):
        return await gw(request).list_sessions()

    @app.get("/api/sessions/{key:path}/detail", dependencies=admin)
    async def session_detail(key: str, request: Request):
        s = await gw(request).get_session(key)
        if s is None:
            raise HTTPException(404, "session not found")
        return s

    @app.post("/api/sessions/{key:path}/untaint", dependencies=admin)
    async def untaint(key: str, request: Request):
        try:
            return await gw(request).untaint(key)
        except KeyError:
            raise HTTPException(404, "session not found")

    @app.get("/api/approvals", dependencies=admin)
    async def approvals(request: Request, status: str | None = None):
        return await gw(request).list_approvals(status)

    @app.post("/api/approvals/{aid}/decide", dependencies=admin)
    async def decide(aid: str, body: DecideIn, request: Request):
        try:
            return await gw(request).decide(aid, body.approve, body.by)
        except KeyError:
            raise HTTPException(404, "approval not found")

    @app.get("/api/policies", dependencies=admin)
    async def policies(request: Request):
        return await gw(request).list_policies()

    @app.post("/api/policies", dependencies=admin)
    async def save_policy(body: PolicyIn, request: Request):
        try:
            return await gw(request).save_policy(body.yaml, body.note, body.activate)
        except PolicyError as e:
            raise HTTPException(422, str(e))

    @app.post("/api/policies/{pid}/activate", dependencies=admin)
    async def activate(pid: int, request: Request):
        try:
            return await gw(request).activate_policy(pid)
        except KeyError:
            raise HTTPException(404, "policy not found")

    @app.post("/api/policies/generate", dependencies=admin)
    async def generate(body: GenerateIn, request: Request):
        return await gw(request).generate_policy(body.hours, body.sessions)

    @app.post("/api/mode", dependencies=admin)
    async def set_mode(body: ModeIn, request: Request):
        return await gw(request).set_mode(body.mode)

    @app.get("/api/grants", dependencies=admin)
    async def grants(request: Request):
        return await gw(request).list_grants()

    @app.post("/api/grants", dependencies=admin)
    async def create_grant(body: GrantIn, request: Request):
        return await gw(request).create_grant(body.label, body.tools, body.paths, body.hosts, body.ttl_minutes)

    @app.delete("/api/grants/{gid}", dependencies=admin)
    async def revoke_grant(gid: str, request: Request):
        await gw(request).revoke_grant(gid)
        return {"ok": True}

    # ------------------------------------------------------------ agent runs
    def runs(request: Request) -> RunManager:
        return request.app.state.runs

    @app.get("/api/integrations", dependencies=admin)
    async def integrations(request: Request):
        return await runs(request).integrations()

    @app.get("/api/github/issues", dependencies=admin)
    async def gh_issues(request: Request, repo: str = Query(..., max_length=200)):
        try:
            return await runs(request).issues(repo)
        except GitHubError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/runs", dependencies=admin)
    async def create_run(body: RunIn, request: Request):
        try:
            return await runs(request).create(body.issue)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.get("/api/runs", dependencies=admin)
    async def list_runs(request: Request):
        return await runs(request).list()

    @app.get("/api/runs/{rid}", dependencies=admin)
    async def get_run(rid: str, request: Request):
        r = await runs(request).get(rid)
        if r is None:
            raise HTTPException(404, "run not found")
        return r

    @app.get("/api/runs/{rid}/patch", dependencies=admin)
    async def run_patch(rid: str, request: Request):
        r = await runs(request).get(rid)
        if r is None:
            raise HTTPException(404, "run not found")
        return PlainTextResponse(r["diff"], headers={"Content-Disposition": f'attachment; filename="forgeguard-{rid}.patch"'})

    @app.post("/api/runs/{rid}/{action}", dependencies=admin)
    async def run_action(rid: str, action: str, request: Request):
        m = runs(request)
        try:
            if action == "approve":
                return await m.approve(rid)
            if action == "reject":
                return await m.reject(rid)
            if action == "cancel":
                return await m.cancel(rid)
        except KeyError:
            raise HTTPException(404, "run not found")
        except (ValueError, GitHubError) as e:
            raise HTTPException(400, str(e))
        raise HTTPException(404, "unknown action")

    @app.post("/api/github/webhook")
    async def github_webhook(request: Request):
        m = runs(request)
        body = await request.body()
        if not m.verify_signature(body, request.headers.get("x-hub-signature-256", "")):
            raise HTTPException(401, "invalid webhook signature")
        event = request.headers.get("x-github-event", "")
        if event == "ping":
            return {"ok": True, "pong": True}
        try:
            return await m.handle_webhook(event, json.loads(body or b"{}"))
        except ValueError as e:
            return {"ok": False, "error": str(e)}

    @app.post("/api/admin/reset", dependencies=admin)
    async def reset(request: Request):
        await gw(request).reset_demo_data()
        return {"ok": True}

    return app


app = create_app()
