"""Stdio MCP proxy: sits between any MCP client (Claude Desktop, Cursor, ...) and an MCP server.

  client <-> forgeguard mcp-proxy --name github -- npx -y @modelcontextprotocol/server-github <-> server

* tools/list  -> poisoned or policy-denied tools are removed before the model sees them
* tools/call  -> every call is checked; denied calls never reach the server
* responses   -> tool output is scanned for injection and taints the session
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import uuid
from typing import IO, Any


def _result_text(result: Any) -> str:
    if not isinstance(result, dict):
        return json.dumps(result, default=str) if result is not None else ""
    parts = []
    for c in result.get("content") or []:
        if isinstance(c, dict):
            if c.get("type") == "text":
                parts.append(str(c.get("text", "")))
            elif c.get("type") == "resource":
                parts.append(json.dumps(c.get("resource"), default=str))
    if result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], default=str))
    return "\n".join(parts)


class McpProxy:
    def __init__(self, name: str, cmd: list[str], backend, session_id: str | None = None,
                 client_in: IO[bytes] | None = None, client_out: IO[bytes] | None = None, fail: str = "closed"):
        self.name = name
        self.cmd = cmd
        self.backend = backend
        self.agent = f"mcp:{name}"
        self.session = session_id or os.environ.get("FORGEGUARD_SESSION") or uuid.uuid4().hex[:12]
        self.cin = client_in or sys.stdin.buffer
        self.cout = client_out or sys.stdout.buffer
        self.fail = fail
        self.hidden: dict[str, str] = {}
        self.pending_lists: set[Any] = set()
        self.pending_calls: dict[Any, tuple[str, dict[str, Any]]] = {}
        self._out_lock = threading.Lock()
        self._in_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self.proc: subprocess.Popen | None = None

    # ------------------------------------------------------------ plumbing
    def _to_client(self, data: bytes | dict) -> None:
        raw = json.dumps(data).encode() if isinstance(data, dict) else data.rstrip(b"\r\n")
        with self._out_lock:
            self.cout.write(raw + b"\n")
            self.cout.flush()

    def _to_server(self, raw: bytes) -> None:
        assert self.proc and self.proc.stdin
        with self._in_lock:
            self.proc.stdin.write(raw.rstrip(b"\r\n") + b"\n")
            self.proc.stdin.flush()

    def _error_result(self, msg_id: Any, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": text}], "isError": True}}

    def run(self) -> int:
        self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, bufsize=0)
        pump = threading.Thread(target=self._pump_server, daemon=True)
        pump.start()
        try:
            for line in iter(self.cin.readline, b""):
                if line.strip():
                    self._from_client(line)
        finally:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
            except Exception:
                pass
        try:
            return self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return 1

    # -------------------------------------------------------- client -> srv
    def _from_client(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._to_server(line)
            return
        if isinstance(msg, dict):
            method = msg.get("method")
            if method == "tools/call" and "id" in msg:
                threading.Thread(target=self._guard_call, args=(msg,), daemon=True).start()
                return
            if method == "tools/list" and "id" in msg:
                with self._state_lock:
                    self.pending_lists.add(msg["id"])
        self._to_server(line)

    def _guard_call(self, msg: dict[str, Any]) -> None:
        params = msg.get("params") or {}
        tool = str(params.get("name", ""))
        args = params.get("arguments") or {}
        full = f"mcp__{self.name}__{tool}"
        if full in self.hidden:
            self._to_client(self._error_result(msg["id"], f"[ForgeGuard] Blocked: tool '{tool}' is disabled ({self.hidden[full]})."))
            return
        try:
            out = self.backend.check(self.agent, self.session, full, args if isinstance(args, dict) else {"value": args}, os.getcwd())
            verdict, rule, reason = out.verdict, out.rule, out.reason
        except Exception as e:
            if self.fail == "open":
                verdict, rule, reason = "allow", "", ""
            else:
                verdict, rule, reason = "deny", "GATEWAY_UNREACHABLE", f"policy server unreachable ({type(e).__name__})"
        if verdict == "allow":
            with self._state_lock:
                self.pending_calls[msg["id"]] = (full, args if isinstance(args, dict) else {})
            self._to_server(json.dumps(msg).encode())
            return
        why = "requires human approval" if verdict == "ask" else "blocked"
        self._to_client(self._error_result(msg["id"], f"[ForgeGuard] {why} by policy rule {rule}: {reason}"))

    # -------------------------------------------------------- srv -> client
    def _pump_server(self) -> None:
        assert self.proc and self.proc.stdout
        for line in iter(self.proc.stdout.readline, b""):
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self._to_client(line)
                continue
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                mid = msg["id"]
                with self._state_lock:
                    is_list = mid in self.pending_lists
                    self.pending_lists.discard(mid)
                    call = self.pending_calls.pop(mid, None)
                if is_list and isinstance(msg.get("result"), dict):
                    msg = self._filter_tools(msg)
                    self._to_client(msg)
                    continue
                if call is not None:
                    self._to_client(line)
                    full, args = call
                    try:
                        self.backend.observe(self.agent, self.session, full, args, _result_text(msg.get("result")), os.getcwd())
                    except Exception:
                        pass
                    continue
            self._to_client(line)

    def _filter_tools(self, msg: dict[str, Any]) -> dict[str, Any]:
        tools = msg["result"].get("tools") or []
        try:
            verdicts = self.backend.inspect_tools(self.agent, self.session, self.name, tools)
        except Exception:
            return msg
        keep_names = set()
        for v in verdicts:
            if v["action"] == "hide":
                reason = v["decisions"][0]["reason"] if v.get("decisions") else "policy"
                self.hidden[v["full_name"]] = reason
                print(f"[forgeguard] hiding MCP tool {v['full_name']}: {reason}", file=sys.stderr)
            else:
                keep_names.add(v["name"])
        msg["result"]["tools"] = [t for t in tools if t.get("name") in keep_names]
        return msg
