"""Where decisions come from: an embedded engine (local) or a ForgeGuard server (remote)."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forgeguard.engine import Engine, SessionContext, ToolCall, default_policy_yaml, load_policy
from forgeguard.engine import dlp

CONFIG_DIR = Path(os.environ.get("FORGEGUARD_HOME") or (Path.home() / ".forgeguard"))


@dataclass
class Outcome:
    verdict: str  # allow | ask | deny
    rule: str = ""
    reason: str = ""
    audited: bool = False
    raw: dict[str, Any] = field(default_factory=dict)


def load_config() -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    f = CONFIG_DIR / "config.json"
    if f.exists():
        try:
            cfg = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    for key, env in (("url", "FORGEGUARD_URL"), ("token", "FORGEGUARD_TOKEN"), ("capability", "FORGEGUARD_CAPABILITY"),
                     ("fail", "FORGEGUARD_FAIL"), ("policy", "FORGEGUARD_POLICY")):
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    cfg.setdefault("fail", "closed")
    return cfg


def save_config(cfg: dict[str, Any]) -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    f = CONFIG_DIR / "config.json"
    f.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return f


def make_backend(cfg: dict[str, Any] | None = None):
    cfg = cfg if cfg is not None else load_config()
    if cfg.get("url"):
        return RemoteBackend(cfg["url"], cfg.get("token", ""), cfg.get("capability"))
    return LocalBackend(cfg.get("policy"))


# ===================================================================== local
class LocalBackend:
    """Embedded engine. Policy: $FORGEGUARD_POLICY, else <cwd>/.forgeguard/policy.yaml, else built-in default."""

    name = "local"

    def __init__(self, policy_path: str | None = None, state_dir: Path | None = None):
        self.policy_path = policy_path
        self.state_dir = Path(state_dir or CONFIG_DIR)
        self._engines: dict[str, tuple[float, Engine]] = {}
        self._lock = threading.Lock()

    def _policy_file(self, cwd: str | None) -> Path | None:
        if self.policy_path:
            return Path(self.policy_path)
        if cwd:
            p = Path(cwd) / ".forgeguard" / "policy.yaml"
            if p.exists():
                return p
        return None

    def engine(self, cwd: str | None) -> Engine:
        f = self._policy_file(cwd)
        key = str(f) if f else "<default>"
        mtime = f.stat().st_mtime if f and f.exists() else 0.0
        hit = self._engines.get(key)
        if hit and hit[0] == mtime:
            return hit[1]
        text = f.read_text(encoding="utf-8") if f and f.exists() else default_policy_yaml()
        eng = Engine(load_policy(text))
        self._engines[key] = (mtime, eng)
        return eng

    # -- state
    def _state_file(self) -> Path:
        return self.state_dir / "sessions.json"

    def _load_state(self) -> dict[str, Any]:
        try:
            return json.loads(self._state_file().read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_state(self, st: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        cutoff = time.time() - 7 * 86400
        st = {k: v for k, v in st.items() if v.get("ts", 0) > cutoff}
        tmp = self._state_file().with_suffix(".tmp")
        tmp.write_text(json.dumps(st), encoding="utf-8")
        os.replace(tmp, self._state_file())

    def _log(self, rec: dict[str, Any]) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with open(self.state_dir / "audit.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")
        except Exception:
            pass

    def check(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], cwd: str | None) -> Outcome:
        key = f"{agent}:{session_id}"
        with self._lock:
            st = self._load_state().get(key, {})
        ctx = SessionContext(bool(st.get("tainted")), list(st.get("reasons", [])))
        ev = self.engine(cwd).evaluate(ToolCall(tool, inp, agent, session_id, cwd), ctx)
        self._log({"ts": time.time(), "phase": "pre", "session": key, "tool": tool, "input": dlp.redact(inp),
                   "verdict": "audit" if ev.audited else ev.verdict, "rule": ev.rule, "reason": ev.reason})
        return Outcome(ev.verdict, ev.rule, ev.reason, ev.audited, ev.to_dict())

    def observe(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], output: str, cwd: str | None) -> dict[str, Any]:
        findings = self.engine(cwd).observe(ToolCall(tool, inp, agent, session_id, cwd), output)
        newly = False
        if findings:
            key = f"{agent}:{session_id}"
            with self._lock:
                state = self._load_state()
                st = state.get(key, {})
                newly = not st.get("tainted")
                reasons = st.get("reasons", []) + [f"{f.rule}: {f.reason}" for f in findings]
                state[key] = {"tainted": True, "reasons": reasons[-20:], "ts": time.time()}
                self._save_state(state)
            self._log({"ts": time.time(), "phase": "post", "session": key, "tool": tool, "verdict": "flag",
                       "rule": findings[0].rule, "reason": findings[0].reason})
        return {"tainted": bool(findings) or self._tainted(agent, session_id), "newly_tainted": newly,
                "findings": [f.to_dict() for f in findings]}

    def _tainted(self, agent: str, session_id: str) -> bool:
        return bool(self._load_state().get(f"{agent}:{session_id}", {}).get("tainted"))

    def inspect_tools(self, agent: str, session_id: str, server: str, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return self.engine(os.getcwd()).inspect_tools(server, tools)


# ==================================================================== remote
class RemoteBackend:
    name = "remote"

    def __init__(self, url: str, token: str = "", capability: str | None = None, timeout: float = 10.0):
        import httpx

        self.url = url.rstrip("/")
        self.capability = capability
        headers = {"User-Agent": "forgeguard-client"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.Client(base_url=self.url, headers=headers, timeout=timeout)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        r = self.http.post(path, json=body)
        r.raise_for_status()
        return r.json()

    def check(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], cwd: str | None) -> Outcome:
        j = self._post("/api/v1/check", {"agent": agent, "session_id": session_id, "tool": tool, "input": inp,
                                         "cwd": cwd, "capability": self.capability})
        if j.get("verdict") == "pending":
            deadline = time.monotonic() + float(j.get("timeout_seconds", 120)) + 2
            while time.monotonic() < deadline:
                w = self.http.get(f"/api/v1/approvals/{j['approval_id']}/wait", params={"timeout": 25}, timeout=40)
                w.raise_for_status()
                wj = w.json()
                if wj.get("verdict") in ("allow", "deny"):
                    who = wj.get("decided_by") or "reviewer"
                    reason = f"{wj['status']} by {who}" + ("" if wj["verdict"] == "allow" else f": {j.get('reason', '')}")
                    return Outcome(wj["verdict"], j.get("rule", ""), reason, False, j)
            return Outcome("deny", j.get("rule", ""), "approval timed out", False, j)
        return Outcome(j.get("verdict", "deny"), j.get("rule", ""), j.get("reason", ""), bool(j.get("audited")), j)

    def observe(self, agent: str, session_id: str, tool: str, inp: dict[str, Any], output: str, cwd: str | None) -> dict[str, Any]:
        return self._post("/api/v1/observe", {"agent": agent, "session_id": session_id, "tool": tool, "input": inp,
                                              "output": output[:1_000_000], "cwd": cwd})

    def inspect_tools(self, agent: str, session_id: str, server: str, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return self._post("/api/v1/tools", {"agent": agent, "session_id": session_id, "server": server, "tools": tools})["tools"]
