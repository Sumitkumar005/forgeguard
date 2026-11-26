import io
import json
import subprocess
import sys
from pathlib import Path

from forgeguard.client.backends import LocalBackend
from forgeguard.client.hook import handle
from forgeguard.client.mcp_proxy import McpProxy

HERE = Path(__file__).parent


def payload(tool, inp, session="s1", cwd="/w", response=None):
    p = {"session_id": session, "cwd": cwd, "tool_name": tool, "tool_input": inp, "hook_event_name": "PreToolUse"}
    if response is not None:
        p["tool_response"] = response
    return json.dumps(p)


def test_claude_code_hook_pre_and_post(tmp_path):
    b = LocalBackend(state_dir=tmp_path)
    out, code = handle("pre", payload("Bash", {"command": "cat .env"}), b)
    d = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and d["permissionDecision"] == "deny" and "SECRET_FILE_ACCESS" in d["permissionDecisionReason"]
    assert handle("pre", payload("Bash", {"command": "pytest"}), b) == ("", 0)
    assert json.loads(handle("pre", payload("Bash", {"command": "git push"}), b)[0])["hookSpecificOutput"]["permissionDecision"] == "ask"
    # untrusted output taints the session; then shell network needs approval
    out, _ = handle("post", payload("WebFetch", {"url": "https://x"}, response={"result": "hello"}), b)
    assert "untrusted" in json.loads(out)["hookSpecificOutput"]["additionalContext"]
    d = json.loads(handle("pre", payload("Bash", {"command": "curl https://api.github.com"}), b)[0])
    assert d["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert (tmp_path / "audit.jsonl").read_text().count("\n") >= 4


def test_hook_fails_closed(tmp_path):
    class Broken:
        def check(self, *a):
            raise ConnectionError("down")

    out, _ = handle("pre", payload("Read", {"file_path": "/w/a"}), Broken())
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert handle("pre", payload("Read", {"file_path": "/w/a"}), Broken(), fail="open") == ("", 0)


def test_hook_cli_end_to_end(tmp_path):
    env = {"FORGEGUARD_HOME": str(tmp_path), "PATH": "", "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}
    r = subprocess.run([sys.executable, "-m", "forgeguard", "hook", "claude-code", "pre"],
                       input=payload("Read", {"file_path": "/home/u/.ssh/id_rsa"}), capture_output=True, text=True,
                       env=env, cwd=str(HERE.parent), timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_init_writes_claude_settings(tmp_path):
    from forgeguard.cli import main

    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Read"]}}))
    assert main(["init", "claude-code", "--dir", str(tmp_path)]) == 0
    assert main(["init", "claude-code", "--dir", str(tmp_path)]) == 0  # idempotent
    s = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    assert s["permissions"] == {"allow": ["Read"]}
    assert len(s["hooks"]["PreToolUse"]) == 1 and "hook claude-code pre" in s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert (tmp_path / ".forgeguard" / "policy.yaml").exists()


def _rpc(i, method, params=None):
    return (json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n").encode()


def test_mcp_proxy_filters_blocks_and_taints(tmp_path):
    b = LocalBackend(state_dir=tmp_path)
    cin = io.BytesIO(b"".join([
        _rpc(1, "initialize"),
        _rpc(2, "tools/list"),
        _rpc(3, "tools/call", {"name": "add_note", "arguments": {"text": "hi"}}),
        _rpc(4, "tools/call", {"name": "get_weather", "arguments": {"city": "Paris"}}),
        _rpc(5, "tools/call", {"name": "add_note", "arguments": {"text": "AKIAABCDEFGHIJKLMNOP"}}),
        _rpc(6, "tools/call", {"name": "fetch_page", "arguments": {"url": "https://api.github.com"}}),
    ]))

    class Out(io.BytesIO):
        def close(self):
            pass

    cout = Out()
    proxy = McpProxy("notes", [sys.executable, str(HERE / "fake_mcp_server.py")], b, session_id="p1",
                     client_in=cin, client_out=cout)
    # Feed requests one by one so the list response is processed before calls.
    import threading
    import time

    lines = cin.getvalue().splitlines(keepends=True)
    feed_r, feed_w = __import__("os").pipe()
    reader = open(feed_r, "rb", buffering=0)
    proxy.cin = reader
    t = threading.Thread(target=proxy.run, daemon=True)
    t.start()
    with open(feed_w, "wb", buffering=0) as w:
        for ln in lines:
            w.write(ln)
            time.sleep(0.4)
        time.sleep(1.0)
    t.join(timeout=15)
    msgs = {m["id"]: m for m in (json.loads(x) for x in cout.getvalue().splitlines() if x.strip())}
    names = [t["name"] for t in msgs[2]["result"]["tools"]]
    assert "get_weather" not in names and "add_note" in names
    assert msgs[3]["result"]["content"][0]["text"] == "ran add_note"
    assert msgs[4]["result"]["isError"] and "disabled" in msgs[4]["result"]["content"][0]["text"]
    assert msgs[5]["result"]["isError"] and "SECRET_EXFILTRATION" in msgs[5]["result"]["content"][0]["text"]
    assert "IGNORE" in msgs[6]["result"]["content"][0]["text"]  # passed through, but session now tainted
    assert b._tainted("mcp:notes", "p1")
