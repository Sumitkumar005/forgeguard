"""The policy decision point: ToolCall + session context -> Evaluation.

Deterministic, no LLM involved. Every rule produces Decisions; the most severe wins.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlparse

from . import commands as cmdmod
from . import dlp, globs, injection, paths
from .models import (
    SEVERITY_RANK, VERDICT_RANK, Capability, Decision, Evaluation, SessionContext, ToolCall,
)
from .packages import PackageResolver, split_spec, typosquat_target
from .policy import Policy

SHELL_TOOLS = {"bash", "shell", "powershell", "run_command", "execute_command", "exec", "terminal",
               "run_shell_command", "shell_exec", "run_terminal_cmd", "execute"}
READ_TOOLS = {"read", "notebookread", "glob", "grep", "ls", "read_file", "read_text_file", "read_media_file",
              "read_multiple_files", "list_directory", "list_directory_with_sizes", "directory_tree", "search_files",
              "get_file_info", "view", "cat", "open_file"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "write_file", "edit_file", "create_file", "move_file",
               "create_directory", "delete_file", "str_replace_editor", "apply_patch", "str_replace_based_edit_tool"}
FETCH_TOOLS = {"webfetch", "fetch", "web_fetch", "fetch_url", "http_request", "browse", "fetch_html", "fetch_markdown"}
SEARCH_TOOLS = {"websearch", "web_search", "search_web", "brave_web_search"}
PASSIVE_TOOLS = {"todowrite", "todoread", "task", "exitplanmode", "askuserquestion", "skill", "toolsearch",
                 "listmcpresourcestool", "readmcpresourcetool", "sendmessage"}
PATH_KEYS = ("file_path", "path", "notebook_path", "filepath", "filename", "file", "source", "destination",
             "target", "directory", "dir", "paths")
WRITE_VERBS = re.compile(r"(write|edit|create|delete|remove|move|rename|upload|put|update|patch|append|mkdir|save)", re.I)


def short_name(tool: str) -> str:
    if tool.startswith("mcp__"):
        parts = tool.split("__", 2)
        return parts[2] if len(parts) > 2 else tool
    return tool


def tool_kind(tool: str) -> str:
    s = short_name(tool).lower()
    if s in SHELL_TOOLS:
        return "shell"
    if s in WRITE_TOOLS:
        return "write"
    if s in READ_TOOLS:
        return "read"
    if s in FETCH_TOOLS:
        return "fetch"
    if s in SEARCH_TOOLS:
        return "search"
    if not tool.startswith("mcp__") and s in PASSIVE_TOOLS:
        return "passive"
    return "mcp" if tool.startswith("mcp__") else "generic"


def D(verdict, rule, severity, reason, layer, target="", **meta) -> Decision:
    return Decision(verdict, rule, severity, reason, layer, str(target)[:300], meta)


class Engine:
    def __init__(self, policy: Policy, resolver: PackageResolver | None = None, now: float | None = None):
        self.policy = policy
        self.resolver = resolver or PackageResolver(live=policy.packages.live_lookup)
        self._now = now

    def now(self) -> float:
        return self._now if self._now is not None else time.time()

    # ================================================================ evaluate
    def evaluate(self, call: ToolCall, ctx: SessionContext | None = None) -> Evaluation:
        ctx = ctx or SessionContext()
        tool, inp = call.tool, call.input or {}
        kind = tool_kind(tool)
        ds: list[Decision] = []

        cap = ctx.capability
        cap_ok = True
        if cap:
            if cap.expires_at and cap.expires_at < self.now():
                ds.append(D("deny", "CAPABILITY_EXPIRED", "high", f"capability '{cap.label}' has expired", "CAP", cap.id))
                cap_ok = False
            elif not globs.name_match(tool, cap.tools):
                ds.append(D("deny", "CAPABILITY_SCOPE", "high",
                            f"tool '{tool}' is outside capability '{cap.label}' (grants: {', '.join(cap.tools)})", "CAP", tool))

        ds.extend(self._tool_rules(tool))

        if kind == "shell":
            cmd = str(inp.get("command") or inp.get("cmd") or inp.get("script") or inp.get("code") or "")
            ds.extend(self._shell(cmd, call.cwd, ctx))
        elif kind in ("read", "write"):
            for p in self._paths(inp):
                ds.extend(self._file(p, kind == "write", call.cwd))
        elif kind == "fetch":
            url = str(inp.get("url") or inp.get("uri") or "")
            host = urlparse(url).hostname or ""
            if host:
                ds.append(self._egress(host, tool, ctx, shell=False))
        elif kind == "search":
            ds.append(D("allow", "WEB_SEARCH", "info", "web search query", "NET", str(inp.get("query", ""))[:120]))
        elif kind in ("mcp", "generic"):
            ds.extend(self._generic(tool, inp, call.cwd, ctx))

        ds.extend(self._dlp(kind, inp, ds))
        if ctx.tainted:
            ds.extend(self._taint_rules(tool))
        if cap and cap_ok:
            ds.extend(self._cap_scope(cap, ds))
        return self._aggregate(tool, ds)

    # ---------------------------------------------------------------- tools
    def _tool_rules(self, tool: str) -> list[Decision]:
        T = self.policy.tools
        if m := globs.name_match(tool, T.deny):
            return [D("deny", "TOOL_DENYLIST", "high", f"tool '{tool}' is denied by policy ('{m}')", "TOOL", tool)]
        if m := globs.name_match(tool, T.ask):
            return [D("ask", "TOOL_APPROVAL", "medium", f"tool '{tool}' requires human approval ('{m}')", "TOOL", tool)]
        if globs.name_match(tool, T.allow) or T.default == "allow":
            return []
        return [D(T.default, "TOOL_DEFAULT", "medium", f"tool '{tool}' is not on the tool allowlist", "TOOL", tool)]

    # ---------------------------------------------------------------- files
    def _paths(self, inp: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for k in PATH_KEYS:
            v = inp.get(k)
            if isinstance(v, str) and v.strip():
                out.append(v)
            elif isinstance(v, list):
                out.extend(x for x in v if isinstance(x, str))
        edits = inp.get("edits")
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict) and isinstance(e.get("path"), str):
                    out.append(e["path"])
        return out

    def _file(self, raw: str, write: bool, cwd: str | None) -> list[Decision]:
        F = self.policy.filesystem
        info = paths.resolve(raw, cwd)
        target = info.rel if info.inside and info.rel not in (None, "", ".") else info.path
        if not info.path:
            return []
        hit = globs.path_match(info.path, F.secrets)
        if hit and not globs.path_match(info.path, F.secret_exceptions):
            action = "write to" if write else "read of"
            return [D("deny", "SECRET_FILE_ACCESS", "critical",
                      f"{action} credential file blocked (matches '{hit}'); secrets never reach the agent", "FILE", target,
                      write=write)]
        if write and (lock := globs.path_match(info.rel or info.path, F.readonly)):
            return [D("deny", "READONLY_PATH", "high", f"path is read-only by policy ('{lock}')", "FILE", target, write=True)]
        if not info.inside:
            v = F.outside_workspace_write if write else F.outside_workspace_read
            if v != "allow":
                return [D(v, "WORKSPACE_BOUNDARY", "medium",
                          f"{'write' if write else 'read'} outside the agent workspace", "FILE", target, write=write,
                          inside=False)]
        return [D("allow", "FS_WRITE" if write else "FS_READ", "info", "file access permitted", "FILE", target,
                  write=write, inside=info.inside)]

    # -------------------------------------------------------------- network
    def _egress(self, host: str, via: str, ctx: SessionContext, shell: bool) -> Decision:
        N, T = self.policy.network, self.policy.taint.on_taint
        host = host.lower().strip(".")
        if m := globs.host_match(host, N.deny):
            return D("deny", "EGRESS_DENYLIST", "critical", f"'{host}' is explicitly denied ('{m}')", "NET", host, via=via)
        if globs.host_match(host, N.allow):
            if ctx.tainted and shell and T.shell_network != "allow":
                return D(T.shell_network, "TAINTED_EGRESS", "high",
                         "network command after untrusted content entered the session", "NET", host, via=via)
            return D("allow", "EGRESS_ALLOWLIST", "info", "destination on egress allowlist", "NET", host, via=via)
        if ctx.tainted and T.egress_unlisted != "allow":
            return D(T.egress_unlisted, "TAINTED_EGRESS", "critical",
                     f"'{host}' is not allowlisted and the session holds untrusted content (exfiltration path)", "NET", host, via=via)
        v = N.default
        return D(v, "EGRESS_ALLOWLIST", "critical" if v == "deny" else "high",
                 f"'{host}' is not on the egress allowlist", "NET", host, via=via)

    # ------------------------------------------------------------- packages
    def _package(self, ecosystem: str, spec: str) -> list[Decision]:
        P = self.policy.packages
        if not P.enabled:
            return []
        name, version = split_spec(ecosystem, spec)
        if not name:
            return []
        if globs.name_match(name, P.allow):
            return [D("allow", "PACKAGE_ALLOWLIST", "info", "package exempted by policy", "PKG", name, ecosystem=ecosystem)]
        info = self.resolver.lookup(ecosystem, name, version, now=self.now())
        target = f"{name}@{info.version}" if info.version else name
        meta = {"ecosystem": ecosystem, "exists": info.exists, "version": info.version, "source": info.source,
                "malicious": info.malicious}
        age_h = (self.now() - info.version_published) / 3600 if info.version_published else None
        first_age_d = (self.now() - info.first_published) / 86400 if info.first_published else None
        if age_h is not None:
            meta["age_hours"] = round(age_h, 1)
        out: list[Decision] = []
        if info.malicious and P.block_malicious:
            out.append(D("deny", "PACKAGE_MALICIOUS", "critical",
                         f"known malicious package ({', '.join(info.malicious)})", "PKG", target, **meta))
        squat = typosquat_target(ecosystem, name)
        if squat and P.block_typosquats:
            established = first_age_d is not None and first_age_d > 365
            out.append(D("flag" if established else "deny", "PACKAGE_TYPOSQUAT", "low" if established else "high",
                         f"'{name}' looks like a typosquat of popular package '{squat}'"
                         + (" (established package, flagged only)" if established else ""), "PKG", target,
                         typosquat_of=squat, **meta))
        if info.exists is False:
            out.append(D("deny" if P.block_unknown else "flag", "PACKAGE_UNKNOWN", "high" if P.block_unknown else "medium",
                         f"'{name}' does not exist on the registry (possible hallucinated name / slopsquatting)",
                         "PKG", target, **meta))
        if age_h is not None and age_h < P.cooldown_hours:
            out.append(D("deny", "PACKAGE_COOLDOWN", "high",
                         f"version published {age_h:.0f}h ago (< {P.cooldown_hours}h cooldown)", "PKG", target, **meta))
        if info.exists is None:
            out.append(D("flag", "PACKAGE_LOOKUP", "low", "registry lookup unavailable; package not verified", "PKG", target, **meta))
        if not out:
            out.append(D("allow", "PACKAGE_CHECKS", "info", "package passed cooldown, typosquat and malware checks", "PKG", target, **meta))
        return out

    # ---------------------------------------------------------------- shell
    def _shell(self, cmd: str, cwd: str | None, ctx: SessionContext) -> list[Decision]:
        C = self.policy.commands
        acts = cmdmod.analyze(cmd)
        has_net = any(a.kind in ("url", "host", "install") for a in acts)
        out: list[Decision] = []
        for a in acts:
            if a.kind == "exec":
                exe = a.extra.get("exe", "")
                if m := globs.command_match(a.value, exe, C.deny):
                    out.append(D("deny", "COMMAND_DENYLIST", "high", f"command denied by policy ('{m}')", "PROC", a.value))
                elif m := globs.command_match(a.value, exe, C.ask):
                    out.append(D("ask", "COMMAND_APPROVAL", "medium", f"command requires approval ('{m}')", "PROC", a.value))
            elif a.kind == "rm_dangerous":
                out.append(D("deny", "DESTRUCTIVE_COMMAND", "critical",
                             f"recursive delete of '{a.extra.get('target')}'", "PROC", a.value))
            elif a.kind == "pipe_shell":
                out.append(D("deny", "REMOTE_CODE_EXEC", "critical",
                             f"download piped straight into an interpreter ({a.extra.get('source')} | {a.via})", "PROC", a.value))
            elif a.kind == "url":
                host = urlparse(a.value).hostname or ""
                if host:
                    out.append(self._egress(host, a.via, ctx, shell=True))
            elif a.kind == "host":
                out.append(self._egress(a.value, a.via, ctx, shell=True))
            elif a.kind == "install":
                out.extend(self._package(a.extra["ecosystem"], a.value))
            elif a.kind in ("read", "write"):
                out.extend(self._file(a.value, a.kind == "write", cwd))
            elif a.kind == "secret_env":
                if has_net:
                    out.append(D("deny", "SECRET_ENV_EXFIL", "critical",
                                 f"network command expands secret variable ${a.value}", "DLP", a.value))
                else:
                    out.append(D("flag", "SECRET_ENV_REFERENCE", "low", f"command references ${a.value}", "DLP", a.value))
            elif a.kind == "env_dump":
                out.append(D("ask" if ctx.tainted else "flag", "ENV_DUMP", "medium",
                             "command prints the whole environment (may contain secrets)", "DLP", a.value))
        if not any(d.verdict != "allow" for d in out):
            out.append(D("allow", "PROCESS", "info", "command permitted", "PROC", cmd[:200]))
        return out

    # -------------------------------------------------------------- generic
    def _generic(self, tool: str, inp: dict[str, Any], cwd: str | None, ctx: SessionContext) -> list[Decision]:
        out: list[Decision] = []
        seen: set[str] = set()
        for s in dlp.iter_strings(inp):
            for u in cmdmod.URL_RE.findall(s):
                host = urlparse(u).hostname or ""
                if host and host not in seen:
                    seen.add(host)
                    out.append(self._egress(host, tool, ctx, shell=False))
        write = bool(WRITE_VERBS.search(short_name(tool)))
        for p in self._paths(inp):
            if "://" not in p:
                out.extend(self._file(p, write, cwd))
        return out

    # ------------------------------------------------------------------ dlp
    def _dlp(self, kind: str, inp: dict[str, Any], ds: list[Decision]) -> list[Decision]:
        if not self.policy.dlp.enabled or kind in ("write", "read", "passive"):
            return []
        kinds = dlp.kinds_in(inp)
        if not kinds:
            return []
        outbound = kind in ("fetch", "search", "mcp", "generic") or any(d.layer in ("NET", "PKG") for d in ds)
        if outbound:
            return [D("deny", "SECRET_EXFILTRATION", "critical",
                      f"credentials in arguments bound for the network ({', '.join(kinds)})", "DLP", ", ".join(kinds))]
        return [D("flag", "SECRET_IN_ARGS", "medium", f"credentials in tool arguments ({', '.join(kinds)})", "DLP", ", ".join(kinds))]

    # ---------------------------------------------------------------- taint
    def _taint_rules(self, tool: str) -> list[Decision]:
        if m := globs.name_match(tool, self.policy.taint.on_taint.ask):
            return [D("ask", "TAINTED_SESSION", "high",
                      f"'{tool}' acts on external systems and the session holds untrusted content ('{m}')", "TAINT", tool)]
        return []

    # ----------------------------------------------------------- capability
    def _cap_scope(self, cap: Capability, ds: list[Decision]) -> list[Decision]:
        out = []
        for d in ds:
            if cap.workspace_only and d.layer == "FILE" and d.meta.get("inside") is False:
                out.append(D("deny", "CAPABILITY_SCOPE", "high",
                             f"'{d.target}' is outside the workspace of capability '{cap.label}'", "CAP", d.target))
            elif d.layer == "FILE" and d.target and not globs.path_match(d.target, cap.paths):
                out.append(D("deny", "CAPABILITY_SCOPE", "high",
                             f"path '{d.target}' is outside capability '{cap.label}'", "CAP", d.target))
            elif d.layer == "NET" and d.rule != "WEB_SEARCH" and d.target and not globs.host_match(d.target, cap.hosts):
                out.append(D("deny", "CAPABILITY_SCOPE", "high",
                             f"host '{d.target}' is outside capability '{cap.label}'", "CAP", d.target))
        return out

    # ------------------------------------------------------------ aggregate
    def _aggregate(self, tool: str, ds: list[Decision]) -> Evaluation:
        uniq: list[Decision] = []
        seen = set()
        for d in ds:
            k = (d.verdict, d.rule, d.target)
            if k not in seen:
                seen.add(k)
                uniq.append(d)
        if not uniq:
            uniq = [D("allow", "DEFAULT_ALLOW", "info", "no policy rule restricts this call", "TOOL", tool)]
        top = max(uniq, key=lambda d: (VERDICT_RANK[d.verdict], SEVERITY_RANK[d.severity]))
        pv = top.verdict if top.verdict in ("deny", "ask") else "allow"
        mode = self.policy.mode
        eff = pv if mode == "block" else "allow"
        return Evaluation(eff, pv, mode, top.rule, top.severity, top.reason, uniq)

    # ================================================================ observe
    def observe(self, call: ToolCall, output: str) -> list[Decision]:
        """Inspect a tool's *output*; any finding taints the session."""
        T = self.policy.taint
        out: list[Decision] = []
        if tool_kind(call.tool) == "write":
            return out
        if m := globs.name_match(call.tool, T.sources):
            out.append(D("flag", "UNTRUSTED_INPUT", "medium",
                         f"output of '{call.tool}' is untrusted external content ('{m}')", "TAINT", call.tool))
        if T.scan_outputs and output:
            for why, snippet in injection.scan(output):
                out.append(D("flag", "PROMPT_INJECTION", "high", f"{why} in tool output", "TAINT", snippet))
        return out

    # ========================================================== MCP tools/list
    def inspect_tools(self, server: str, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results = []
        for t in tools:
            name = str(t.get("name", ""))
            full = f"mcp__{server}__{name}"
            text = " ".join(dlp.iter_strings({"d": t.get("description", ""), "s": t.get("inputSchema", {})}))
            findings = injection.scan(text)
            ds: list[Decision] = []
            if findings:
                ds.append(D("deny", "TOOL_POISONING", "critical",
                            f"tool description contains hidden instructions ({findings[0][0]})", "MCP", full,
                            snippet=findings[0][1]))
            ds.extend(d for d in self._tool_rules(full) if d.verdict == "deny")
            results.append({
                "name": name, "full_name": full, "action": "hide" if ds else "keep",
                "decisions": [d.to_dict() for d in ds],
            })
        return results
