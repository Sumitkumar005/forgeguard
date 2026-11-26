"""forgeguard command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from forgeguard import __version__

HOOK_MARK = "forgeguard hook claude-code"


def _hook_cmd(event: str) -> str:
    py = sys.executable.replace("\\", "/")
    return f'"{py}" -m forgeguard hook claude-code {event}'


def cmd_hook(a: argparse.Namespace) -> int:
    from forgeguard.client.backends import load_config, make_backend
    from forgeguard.client.hook import handle

    cfg = load_config()
    stdin_text = sys.stdin.read()
    try:
        backend = make_backend(cfg)
    except Exception as e:
        if cfg.get("fail") == "open":
            return 0
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                 "permissionDecisionReason": f"[ForgeGuard] misconfigured: {e}"}}))
        return 0
    out, code = handle(a.event, stdin_text, backend, cfg.get("fail", "closed"))
    if out:
        sys.stdout.write(out)
    return code


def cmd_init(a: argparse.Namespace) -> int:
    from forgeguard.client.backends import load_config, save_config
    from forgeguard.engine import default_policy_yaml

    root = Path(a.dir).resolve()
    settings = root / ".claude" / ("settings.local.json" if a.local_settings else "settings.json")
    settings.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if settings.exists():
        try:
            data = json.loads(settings.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            print(f"error: {settings} is not valid JSON", file=sys.stderr)
            return 1
    hooks = data.setdefault("hooks", {})
    for event, key, timeout in (("pre", "PreToolUse", 180), ("post", "PostToolUse", 30)):
        entries = [e for e in hooks.get(key, []) if not any(HOOK_MARK in h.get("command", "") for h in e.get("hooks", []))]
        entries.append({"matcher": "*", "hooks": [{"type": "command", "command": _hook_cmd(event), "timeout": timeout}]})
        hooks[key] = entries
    settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"✓ Claude Code hooks installed in {settings}")

    if a.server:
        cfg = load_config()
        cfg.update({"url": a.server.rstrip("/"), "token": a.token or cfg.get("token", "")})
        print(f"✓ server config saved to {save_config(cfg)}")
    pol = root / ".forgeguard" / "policy.yaml"
    if not a.server and not pol.exists():
        pol.parent.mkdir(parents=True, exist_ok=True)
        pol.write_text(default_policy_yaml(), encoding="utf-8")
        print(f"✓ local policy written to {pol} (edit it, changes apply immediately)")
    print("Restart Claude Code in this project. Every tool call now goes through ForgeGuard.")
    return 0


def cmd_login(a: argparse.Namespace) -> int:
    import httpx

    from forgeguard.client.backends import load_config, save_config

    url = a.server.rstrip("/")
    r = httpx.get(f"{url}/api/health", timeout=10)
    r.raise_for_status()
    cfg = load_config()
    cfg.update({"url": url, "token": a.token})
    print(f"✓ connected to {url} (policy '{r.json().get('policy')}', mode {r.json().get('mode')}); saved {save_config(cfg)}")
    return 0


def cmd_logout(a: argparse.Namespace) -> int:
    from forgeguard.client.backends import load_config, save_config

    cfg = load_config()
    for k in ("url", "token", "capability"):
        cfg.pop(k, None)
    save_config(cfg)
    print("✓ switched to local mode")
    return 0


def cmd_proxy(a: argparse.Namespace) -> int:
    from forgeguard.client.backends import load_config, make_backend
    from forgeguard.client.mcp_proxy import McpProxy

    cmd = list(a.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("usage: forgeguard mcp-proxy --name NAME -- <server command>", file=sys.stderr)
        return 2
    cfg = load_config()
    return McpProxy(a.name, cmd, make_backend(cfg), fail=cfg.get("fail", "closed")).run()


def cmd_check(a: argparse.Namespace) -> int:
    from forgeguard.engine import Engine, SessionContext, ToolCall, default_policy_yaml, load_policy

    text = Path(a.policy).read_text(encoding="utf-8") if a.policy else default_policy_yaml()
    try:
        inp = json.loads(a.input)
    except json.JSONDecodeError:
        inp = {"command": a.input} if a.tool.lower() in ("bash", "shell", "powershell") else {"value": a.input}
    ev = Engine(load_policy(text)).evaluate(ToolCall(a.tool, inp, cwd=a.cwd or str(Path.cwd())),
                                            SessionContext(tainted=a.tainted))
    icon = {"allow": "✓ ALLOW", "ask": "? ASK", "deny": "✗ DENY"}[ev.policy_verdict]
    print(f"{icon}  {ev.rule}  {ev.reason}" + ("  (audit mode: not enforced)" if ev.audited else ""))
    if a.verbose:
        for d in ev.decisions:
            print(f"   - {d.verdict:5} {d.rule:22} {d.target}  {d.reason}")
    return 0 if ev.policy_verdict == "allow" else 1


def cmd_policy(a: argparse.Namespace) -> int:
    from forgeguard.engine import PolicyError, default_policy_yaml, load_policy

    if a.action == "init":
        p = Path(a.path)
        if p.exists() and not a.force:
            print(f"{p} exists (use --force)", file=sys.stderr)
            return 1
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(default_policy_yaml(), encoding="utf-8")
        print(f"✓ wrote {p}")
        return 0
    if a.action == "validate":
        try:
            pol = load_policy(Path(a.path).read_text(encoding="utf-8"))
        except PolicyError as e:
            print(f"✗ invalid: {e}", file=sys.stderr)
            return 1
        print(f"✓ valid policy '{pol.name}' (mode {pol.mode})")
        return 0
    print(default_policy_yaml())
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("server extras missing: pip install 'forgeguard[server]'", file=sys.stderr)
        return 1
    uvicorn.run("forgeguard.server.app:app", host=a.host, port=a.port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # Windows consoles default to cp1252
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="forgeguard", description="Runtime firewall for AI agents.")
    p.add_argument("--version", action="version", version=f"forgeguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hook", help="agent hook entrypoints (called by the agent, not by you)")
    h.add_argument("agent", choices=["claude-code"])
    h.add_argument("event", choices=["pre", "post"])
    h.set_defaults(fn=cmd_hook)

    i = sub.add_parser("init", help="install ForgeGuard into an agent")
    i.add_argument("agent", choices=["claude-code"])
    i.add_argument("--dir", default=".")
    i.add_argument("--server", help="ForgeGuard server URL (omit for local mode)")
    i.add_argument("--token", help="agent token for the server")
    i.add_argument("--local-settings", action="store_true", help="write .claude/settings.local.json instead")
    i.set_defaults(fn=cmd_init)

    lg = sub.add_parser("login", help="connect this machine to a ForgeGuard server")
    lg.add_argument("--server", required=True)
    lg.add_argument("--token", default="")
    lg.set_defaults(fn=cmd_login)
    lo = sub.add_parser("logout", help="switch back to local mode")
    lo.set_defaults(fn=cmd_logout)

    m = sub.add_parser("mcp-proxy", help="guard a stdio MCP server")
    m.add_argument("--name", required=True, help="server name (tools become mcp__<name>__<tool>)")
    m.add_argument("command", nargs=argparse.REMAINDER)
    m.set_defaults(fn=cmd_proxy)

    c = sub.add_parser("check", help="evaluate one tool call against a policy")
    c.add_argument("tool")
    c.add_argument("input", help='JSON input, or a shell command for Bash')
    c.add_argument("--policy")
    c.add_argument("--cwd")
    c.add_argument("--tainted", action="store_true")
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(fn=cmd_check)

    po = sub.add_parser("policy", help="policy files")
    po.add_argument("action", choices=["init", "validate", "show"])
    po.add_argument("path", nargs="?", default=".forgeguard/policy.yaml")
    po.add_argument("--force", action="store_true")
    po.set_defaults(fn=cmd_policy)

    s = sub.add_parser("serve", help="run the ForgeGuard control-plane server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)
    s.set_defaults(fn=cmd_serve)

    a = p.parse_args(argv)
    return int(a.fn(a) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
