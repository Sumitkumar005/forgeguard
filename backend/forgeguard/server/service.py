"""Gateway service: stateful policy enforcement (sessions, taint, approvals, capabilities, audit log)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import statistics
import time
from collections import Counter
from typing import Any, AsyncIterator

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from forgeguard.engine import (
    Capability, Engine, PackageResolver, SessionContext, ToolCall, default_policy_yaml, dump_policy, load_policy,
)
from forgeguard.engine import dlp

from .config import Settings
from .db import ApprovalRow, EventRow, GrantRow, PolicyRow, SessionRow, now


class Bus:
    """In-process fan-out for the live dashboard stream."""

    def __init__(self) -> None:
        self._subs: set[asyncio.Queue] = set()

    def publish(self, msg: dict[str, Any]) -> None:
        for q in list(self._subs):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    async def subscribe(self) -> AsyncIterator[dict[str, Any]]:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subs.add(q)
        try:
            while True:
                yield await q.get()
        finally:
            self._subs.discard(q)


def summarize_call(tool: str, inp: dict[str, Any]) -> str:
    for k in ("command", "file_path", "notebook_path", "url", "query", "path", "pattern"):
        v = inp.get(k)
        if isinstance(v, str) and v:
            return v[:300]
    try:
        return json.dumps(inp, default=str)[:300]
    except Exception:
        return str(inp)[:300]


def event_dict(e: EventRow) -> dict[str, Any]:
    return {
        "id": e.id, "ts": e.ts, "session_key": e.session_key, "agent": e.agent, "tool": e.tool, "phase": e.phase,
        "verdict": e.verdict, "policy_verdict": e.policy_verdict, "rule": e.rule, "severity": e.severity,
        "reason": e.reason, "target": e.target, "input": e.input, "decisions": e.decisions,
        "approval_id": e.approval_id, "latency_ms": e.latency_ms, "summary": summarize_call(e.tool, e.input or {}),
    }


def session_dict(s: SessionRow) -> dict[str, Any]:
    return {
        "key": s.key, "agent": s.agent, "session_id": s.session_id, "cwd": s.cwd, "created_at": s.created_at,
        "last_seen": s.last_seen, "tainted": s.tainted, "taint_reasons": s.taint_reasons or [], "checks": s.checks,
        "denied": s.denied, "asked": s.asked, "audited": s.audited,
    }


def approval_dict(a: ApprovalRow) -> dict[str, Any]:
    return {
        "id": a.id, "event_id": a.event_id, "session_key": a.session_key, "agent": a.agent, "tool": a.tool,
        "summary": a.summary, "input": a.input, "rule": a.rule, "reason": a.reason, "status": a.status,
        "created_at": a.created_at, "expires_at": a.expires_at, "decided_at": a.decided_at, "decided_by": a.decided_by,
    }


def grant_dict(g: GrantRow) -> dict[str, Any]:
    return {
        "id": g.id, "label": g.label, "tools": g.tools, "paths": g.paths, "hosts": g.hosts, "created_at": g.created_at,
        "expires_at": g.expires_at, "revoked": g.revoked,
        "active": not g.revoked and (g.expires_at is None or g.expires_at > now()),
    }


class Gateway:
    def __init__(self, sm: async_sessionmaker, settings: Settings) -> None:
        self.sm = sm
        self.settings = settings
        self.bus = Bus()
        self.resolver = PackageResolver(live=settings.live_packages)
        self.policy_id: int | None = None
        self.policy = load_policy(default_policy_yaml())
        self.engine = Engine(self.policy, self.resolver)

    # ---------------------------------------------------------------- policy
    async def load_active_policy(self) -> None:
        async with self.sm() as s:
            row = (await s.execute(select(PolicyRow).where(PolicyRow.active.is_(True)).order_by(PolicyRow.id.desc()))).scalars().first()
            if row is None:
                row = PolicyRow(name="default", yaml=default_policy_yaml(), note="built-in default", active=True)
                s.add(row)
                await s.commit()
        self._apply(row)

    def _apply(self, row: PolicyRow) -> None:
        policy = load_policy(row.yaml)
        resolver = self.resolver if (policy.packages.live_lookup and self.settings.live_packages) else PackageResolver(live=False)
        self.policy, self.policy_id = policy, row.id
        self.engine = Engine(policy, resolver)

    async def list_policies(self) -> list[dict[str, Any]]:
        async with self.sm() as s:
            rows = (await s.execute(select(PolicyRow).order_by(PolicyRow.id.desc()).limit(50))).scalars().all()
        return [{"id": r.id, "name": r.name, "note": r.note, "active": r.active, "created_at": r.created_at,
                 "yaml": r.yaml} for r in rows]

    async def save_policy(self, text: str, note: str, activate: bool) -> dict[str, Any]:
        policy = load_policy(text)  # raises PolicyError
        async with self.sm() as s:
            if activate:
                await s.execute(update(PolicyRow).values(active=False))
            row = PolicyRow(name=policy.name, yaml=text, note=note[:500], active=activate)
            s.add(row)
            await s.commit()
        if activate:
            self._apply(row)
            self.bus.publish({"type": "policy", "id": row.id, "name": row.name, "mode": policy.mode})
        return {"id": row.id, "name": row.name, "active": row.active}

    async def activate_policy(self, pid: int) -> dict[str, Any]:
        async with self.sm() as s:
            row = await s.get(PolicyRow, pid)
            if row is None:
                raise KeyError(pid)
            await s.execute(update(PolicyRow).values(active=False))
            row.active = True
            await s.commit()
        self._apply(row)
        self.bus.publish({"type": "policy", "id": row.id, "name": row.name, "mode": self.policy.mode})
        return {"id": row.id, "name": row.name, "active": True}

    async def set_mode(self, mode: str) -> dict[str, Any]:
        data = self.policy.model_copy(update={"mode": mode})
        return await self.save_policy(dump_policy(data), f"mode -> {mode}", True)

    # ----------------------------------------------------------- capability
    def _sign(self, gid: str) -> str:
        return hmac.new(self.settings.capability_secret, gid.encode(), hashlib.sha256).hexdigest()[:32]

    def token_for(self, gid: str) -> str:
        return f"fgc_{gid}.{self._sign(gid)}"

    async def _capability(self, token: str | None) -> Capability | None:
        if not token:
            return None
        invalid = Capability("invalid", "invalid or revoked capability token", tools=[], paths=[], hosts=[])
        if not token.startswith("fgc_") or "." not in token:
            return invalid
        gid, sig = token[4:].split(".", 1)
        if not hmac.compare_digest(sig, self._sign(gid)):
            return invalid
        async with self.sm() as s:
            g = await s.get(GrantRow, gid)
        if g is None or g.revoked:
            return invalid
        return Capability(g.id, g.label, g.tools or [], g.paths or [], g.hosts or [], g.expires_at)

    async def create_grant(self, label: str, tools: list[str], paths: list[str], hosts: list[str], ttl_minutes: int | None) -> dict[str, Any]:
        gid = secrets.token_hex(6)
        row = GrantRow(id=gid, label=label, tools=tools, paths=paths, hosts=hosts,
                       expires_at=(now() + ttl_minutes * 60) if ttl_minutes else None)
        async with self.sm() as s:
            s.add(row)
            await s.commit()
        return {**grant_dict(row), "token": self.token_for(gid)}

    async def list_grants(self) -> list[dict[str, Any]]:
        async with self.sm() as s:
            rows = (await s.execute(select(GrantRow).order_by(GrantRow.created_at.desc()).limit(100))).scalars().all()
        return [grant_dict(g) for g in rows]

    async def revoke_grant(self, gid: str) -> None:
        async with self.sm() as s:
            await s.execute(update(GrantRow).where(GrantRow.id == gid).values(revoked=True))
            await s.commit()

    # ---------------------------------------------------------------- check
    async def _session(self, s, agent: str, session_id: str, cwd: str | None) -> SessionRow:
        key = f"{agent}:{session_id}"[:255]
        row = await s.get(SessionRow, key)
        if row is None:
            row = SessionRow(key=key, agent=agent[:100], session_id=session_id[:200], cwd=(cwd or None),
                             taint_reasons=[], checks=0, denied=0, asked=0, audited=0, tainted=False)
            s.add(row)
        row.last_seen = now()
        if cwd:
            row.cwd = cwd[:1000]
        return row

    async def check(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], cwd: str | None,
                    capability: str | None = None, cap_obj: Capability | None = None) -> dict[str, Any]:
        t0 = time.perf_counter()
        cap = cap_obj or await self._capability(capability)
        policy, engine = self.policy, self.engine
        async with self.sm() as s:
            sess = await self._session(s, agent, session_id, cwd)
            ctx = SessionContext(bool(sess.tainted), list(sess.taint_reasons or []), cap)
            ev = await asyncio.to_thread(engine.evaluate, ToolCall(tool, inp, agent, session_id, cwd), ctx)
            stored = "audit" if ev.audited else ev.verdict
            safe_input = dlp.redact(inp)
            row = EventRow(
                session_key=sess.key, agent=sess.agent, tool=tool[:255], phase="pre", verdict=stored,
                policy_verdict=ev.policy_verdict, rule=ev.rule, severity=ev.severity, reason=ev.reason,
                target=next((d.target for d in ev.decisions if d.rule == ev.rule), "")[:1000],
                input=safe_input, decisions=[d.to_dict() for d in ev.decisions],
                latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
            s.add(row)
            await s.flush()
            approval = None
            if ev.verdict == "ask" and policy.approvals.channel == "dashboard":
                approval = ApprovalRow(
                    id=secrets.token_hex(8), event_id=row.id, session_key=sess.key, agent=sess.agent, tool=tool[:255],
                    summary=summarize_call(tool, safe_input), input=safe_input, rule=ev.rule, reason=ev.reason,
                    status="pending", expires_at=now() + policy.approvals.timeout_seconds,
                    on_timeout=policy.approvals.on_timeout,
                )
                row.approval_id = approval.id
                s.add(approval)
            sess.checks = (sess.checks or 0) + 1
            if ev.verdict == "deny":
                sess.denied = (sess.denied or 0) + 1
            elif ev.verdict == "ask":
                sess.asked = (sess.asked or 0) + 1
            if ev.audited:
                sess.audited = (sess.audited or 0) + 1
            await s.commit()
            out_event, out_session = event_dict(row), session_dict(sess)
        self.bus.publish({"type": "event", "event": out_event, "session": out_session})
        result = {**ev.to_dict(), "event_id": row.id, "tainted": ctx.tainted, "session": sess.key}
        if approval is not None:
            self.bus.publish({"type": "approval", "approval": approval_dict(approval)})
            result.update(verdict="pending", approval_id=approval.id, timeout_seconds=policy.approvals.timeout_seconds,
                          on_timeout=policy.approvals.on_timeout)
        return result

    # -------------------------------------------------------------- observe
    async def observe(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], output: str,
                      cwd: str | None = None) -> dict[str, Any]:
        findings = await asyncio.to_thread(self.engine.observe, ToolCall(tool, inp, agent, session_id, cwd), output or "")
        async with self.sm() as s:
            sess = await self._session(s, agent, session_id, cwd)
            newly = False
            row = None
            if findings:
                newly = not sess.tainted
                reasons = list(sess.taint_reasons or [])
                for f in findings:
                    r = f"{f.rule}: {f.reason}"
                    if r not in reasons:
                        reasons.append(r)
                sess.tainted, sess.taint_reasons = True, reasons[-20:]
                top = max(findings, key=lambda d: d.severity == "high")
                row = EventRow(
                    session_key=sess.key, agent=sess.agent, tool=tool[:255], phase="post", verdict="flag",
                    policy_verdict="allow", rule=top.rule, severity=top.severity,
                    reason=("session tainted: " if newly else "") + top.reason, target=top.target[:1000],
                    input=dlp.redact(inp), decisions=[d.to_dict() for d in findings],
                )
                s.add(row)
            await s.commit()
            sess_out = session_dict(sess)
            ev_out = event_dict(row) if row is not None else None
        if ev_out:
            self.bus.publish({"type": "event", "event": ev_out, "session": sess_out})
        return {"tainted": sess_out["tainted"], "newly_tainted": newly, "findings": [f.to_dict() for f in findings]}

    async def inspect_tools(self, agent: str, session_id: str, server: str, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results = self.engine.inspect_tools(server, tools)
        hidden = [r for r in results if r["action"] == "hide"]
        if hidden:
            async with self.sm() as s:
                sess = await self._session(s, agent, session_id, None)
                rows = []
                for r in hidden:
                    d = r["decisions"][0]
                    rows.append(EventRow(
                        session_key=sess.key, agent=sess.agent, tool=r["full_name"][:255], phase="tools", verdict="deny",
                        policy_verdict="deny", rule=d["rule"], severity=d["severity"], reason="tool hidden: " + d["reason"],
                        target=d.get("meta", {}).get("snippet", "")[:1000], input={"server": server, "tool": r["name"]},
                        decisions=r["decisions"],
                    ))
                s.add_all(rows)
                await s.commit()
                for row in rows:
                    self.bus.publish({"type": "event", "event": event_dict(row), "session": session_dict(sess)})
        return results

    # ------------------------------------------------------------ approvals
    async def wait_approval(self, aid: str, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.0, min(timeout, 55.0))
        while True:
            async with self.sm() as s:
                a = await s.get(ApprovalRow, aid)
                if a is None:
                    return {"status": "missing", "verdict": "deny"}
                if a.status == "pending" and a.expires_at <= now():
                    a.status, a.decided_at, a.decided_by = "expired", now(), "timeout"
                    await s.commit()
                    self.bus.publish({"type": "approval", "approval": approval_dict(a)})
                if a.status != "pending":
                    verdict = "allow" if a.status == "approved" or (a.status == "expired" and a.on_timeout == "allow") else "deny"
                    return {"status": a.status, "verdict": verdict, "decided_by": a.decided_by}
            if time.monotonic() >= deadline:
                return {"status": "pending", "verdict": "pending"}
            await asyncio.sleep(0.4)

    async def decide(self, aid: str, approve: bool, by: str) -> dict[str, Any]:
        async with self.sm() as s:
            a = await s.get(ApprovalRow, aid)
            if a is None:
                raise KeyError(aid)
            if a.status == "pending":
                a.status = "approved" if approve else "denied"
                a.decided_at, a.decided_by = now(), by[:100]
                ev = await s.get(EventRow, a.event_id)
                if ev is not None:
                    ev.verdict = "allow" if approve else "deny"
                    ev.reason = f"{'approved' if approve else 'denied'} by {by}: {ev.reason}"
                await s.commit()
            out = approval_dict(a)
        self.bus.publish({"type": "approval", "approval": out})
        return out

    async def list_approvals(self, status: str | None) -> list[dict[str, Any]]:
        async with self.sm() as s:
            q = select(ApprovalRow).order_by(ApprovalRow.created_at.desc()).limit(100)
            if status:
                q = q.where(ApprovalRow.status == status)
            rows = (await s.execute(q)).scalars().all()
            for a in rows:
                if a.status == "pending" and a.expires_at <= now():
                    a.status, a.decided_at, a.decided_by = "expired", now(), "timeout"
            await s.commit()
        out = [approval_dict(a) for a in rows]
        return [a for a in out if not status or a["status"] == status]

    # -------------------------------------------------------------- queries
    async def list_events(self, session: str | None, verdict: str | None, limit: int, before: int | None) -> list[dict[str, Any]]:
        async with self.sm() as s:
            q = select(EventRow).order_by(EventRow.id.desc()).limit(min(limit, 500))
            if session:
                q = q.where(EventRow.session_key == session)
            if verdict == "blocked":
                q = q.where(EventRow.verdict.in_(["deny", "audit"]))
            elif verdict:
                q = q.where(EventRow.verdict == verdict)
            if before:
                q = q.where(EventRow.id < before)
            rows = (await s.execute(q)).scalars().all()
        return [event_dict(e) for e in rows]

    async def list_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        async with self.sm() as s:
            rows = (await s.execute(select(SessionRow).order_by(SessionRow.last_seen.desc()).limit(limit))).scalars().all()
        return [session_dict(r) for r in rows]

    async def get_session(self, key: str) -> dict[str, Any] | None:
        async with self.sm() as s:
            row = await s.get(SessionRow, key)
            if row is None:
                return None
            evs = (await s.execute(select(EventRow).where(EventRow.session_key == key).order_by(EventRow.id.asc()).limit(1000))).scalars().all()
        return {**session_dict(row), "events": [event_dict(e) for e in evs]}

    async def untaint(self, key: str) -> dict[str, Any]:
        async with self.sm() as s:
            row = await s.get(SessionRow, key)
            if row is None:
                raise KeyError(key)
            row.tainted, row.taint_reasons = False, []
            await s.commit()
            out = session_dict(row)
        self.bus.publish({"type": "session", "session": out})
        return out

    async def overview(self) -> dict[str, Any]:
        t = now()
        since = t - 86400
        async with self.sm() as s:
            rows = (await s.execute(
                select(EventRow.ts, EventRow.verdict, EventRow.rule, EventRow.phase, EventRow.latency_ms, EventRow.tool)
                .where(EventRow.ts >= since).order_by(EventRow.ts.desc()).limit(50000)
            )).all()
            sessions_active = (await s.execute(select(func.count()).select_from(SessionRow).where(SessionRow.last_seen >= t - 3600))).scalar() or 0
            sessions_total = (await s.execute(select(func.count()).select_from(SessionRow))).scalar() or 0
            tainted = (await s.execute(select(func.count()).select_from(SessionRow).where(SessionRow.tainted.is_(True)))).scalar() or 0
            pending = (await s.execute(select(func.count()).select_from(ApprovalRow).where(
                ApprovalRow.status == "pending", ApprovalRow.expires_at > t))).scalar() or 0
        pre = [r for r in rows if r.phase == "pre"]
        verdicts = Counter(r.verdict for r in pre)
        rules = Counter(r.rule for r in rows if r.verdict in ("deny", "audit", "ask", "flag"))
        tools = Counter(r.tool for r in pre)
        buckets = []
        for h in range(24):
            start = t - (24 - h) * 3600
            hits = [r for r in pre if start <= r.ts < start + 3600]
            c = Counter(r.verdict for r in hits)
            buckets.append({"start": start, "allow": c["allow"], "deny": c["deny"], "ask": c["ask"], "audit": c["audit"]})
        lat = sorted(r.latency_ms for r in pre if r.latency_ms)
        return {
            "mode": self.policy.mode, "policy": self.policy.name, "policy_id": self.policy_id,
            "checks_24h": len(pre), "allowed_24h": verdicts["allow"], "denied_24h": verdicts["deny"],
            "asked_24h": verdicts["ask"], "audited_24h": verdicts["audit"],
            "flags_24h": sum(1 for r in rows if r.verdict == "flag"),
            "sessions_active": sessions_active, "sessions_total": sessions_total, "sessions_tainted": tainted,
            "approvals_pending": pending,
            "latency_p50_ms": round(statistics.median(lat), 2) if lat else 0,
            "latency_p95_ms": round(lat[min(len(lat) - 1, int(0.95 * (len(lat) - 1)))], 2) if lat else 0,
            "top_rules": [{"rule": k, "count": v} for k, v in rules.most_common(8)],
            "top_tools": [{"tool": k, "count": v} for k, v in tools.most_common(8)],
            "hourly": buckets,
        }

    async def generate_policy(self, hours: int, sessions: list[str] | None) -> dict[str, Any]:
        """Harden-Runner style: learn a least-privilege policy from observed (audit) behaviour."""
        async with self.sm() as s:
            q = select(EventRow).where(EventRow.phase == "pre", EventRow.ts >= now() - hours * 3600).limit(20000)
            if sessions:
                q = q.where(EventRow.session_key.in_(sessions))
            rows = (await s.execute(q)).scalars().all()
        tools: Counter = Counter()
        hosts: Counter = Counter()
        for e in rows:
            tools[e.tool] += 1
            for d in e.decisions or []:
                if d.get("layer") == "NET" and d.get("target") and d.get("rule") != "WEB_SEARCH":
                    if d.get("rule") not in ("EGRESS_DENYLIST", "SECRET_EXFILTRATION"):
                        hosts[d["target"]] += 1
        base = self.policy.model_copy(deep=True)
        base.name = f"learned-{time.strftime('%Y%m%d-%H%M')}"
        base.mode = "block"
        base.tools.default = "ask"
        base.tools.allow = sorted(set(base.tools.allow) | set(tools))
        base.network.allow = sorted(set(base.network.allow) | set(hosts))
        base.network.default = "deny"
        header = (
            f"# Generated by ForgeGuard from {len(rows)} observed tool calls over the last {hours}h.\n"
            f"# Tools seen: {len(tools)} | hosts seen: {len(hosts)}. Unlisted tools now need approval;\n"
            f"# unlisted hosts are denied. Review before activating.\n"
        )
        return {
            "yaml": header + dump_policy(base), "events": len(rows),
            "tools": [{"name": k, "count": v} for k, v in tools.most_common()],
            "hosts": [{"host": k, "count": v} for k, v in hosts.most_common()],
        }

    async def reset_demo_data(self) -> None:
        async with self.sm() as s:
            for model in (EventRow, ApprovalRow, SessionRow):
                await s.execute(delete(model))
            await s.commit()
