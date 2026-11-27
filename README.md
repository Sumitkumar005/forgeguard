<p align="center">
  <img src="docs/img/logo.svg" width="72" alt="ForgeGuard logo" />
</p>

<h1 align="center">ForgeGuard</h1>

<p align="center">
  <b>The runtime firewall for AI coding agents.</b><br/>
  Assume the agent is compromised, and make sure it still can't do damage.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-FF6A3D" />
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-54%20passing-2ea043" />
  <img alt="LLM in security path" src="https://img.shields.io/badge/LLM%20in%20security%20path-none-111" />
</p>

<p align="center">
  <img src="docs/img/hero.png" alt="ForgeGuard landing page" width="100%" />
</p>

---

AI coding agents read GitHub issues, web pages and MCP tool descriptions, and then run shell commands on your
machine. Any of that text can hijack the agent. **Prompt injection cannot be reliably prevented at the model**,
so ForgeGuard enforces security where it can be guaranteed: at the tool-call boundary.

Every shell command, file access, network request, package install and MCP call is evaluated by a
**deterministic policy engine before it executes** (~3 ms p50). No model decides what is safe.

## Highlights

| | |
|---|---|
| 🔒 **Secret isolation & DLP** | `.env`, SSH keys and cloud credentials can't be read; API keys in URLs, commands or MCP arguments never leave the machine. Audit logs are redacted. |
| 🌐 **Egress control** | Allowlisted hosts only; unknown destinations are denied or need approval. |
| 🧪 **Taint tracking** | Once a session reads untrusted content (issues, web pages, suspicious outputs), new hosts are denied and external writes need a human. |
| 📦 **Supply-chain guard** | Typosquats, versions younger than 72h ("slopsquatting") and OSV-flagged malware are blocked, using live PyPI, npm and OSV data. |
| 🧰 **MCP tool-poisoning defence** | A stdio proxy hides tools whose descriptions carry hidden instructions before the model sees them. |
| 🎟️ **Capability tokens** | Scope a task to specific tools, paths and hosts with HMAC-signed, expiring grants. |
| 👤 **Human-in-the-loop** | `git push`, deploys and post-taint network calls pause until approved in the console. |
| 🤖 **Guarded issue agent** | Turns a real GitHub issue into a reviewed pull request, with every action enforced by the same policy. |

## See it in action

**A real GitHub issue → a reviewed pull request.** The issue text is treated as untrusted, every action is checked, and nothing merges without approval.

<img src="docs/img/agent-run.png" alt="Guarded agent run" width="100%" />

**The same prompt-injection attack, with and without enforcement.**

| Block mode: contained | Audit mode: what the attacker would get |
|---|---|
| <img src="docs/img/simulator-block.png" alt="Attack contained" /> | <img src="docs/img/simulator-audit.png" alt="Attack compromised in audit mode" /> |

**Control plane:** live audit trail, sessions, approvals and policy-as-code.

| Overview | Live events | Policy |
|---|---|---|
| <img src="docs/img/overview.png" alt="Overview" /> | <img src="docs/img/events.png" alt="Live events" /> | <img src="docs/img/policy.png" alt="Policy editor" /> |

## Architecture

```mermaid
flowchart LR
    subgraph Agents
        CC[Claude Code<br/>PreToolUse / PostToolUse hooks]
        MCPC[Claude Desktop · Cursor<br/>any MCP client]
        AG[ForgeGuard Agent<br/>GitHub issue → PR]
        API[Any agent<br/>HTTP API]
    end

    MCPC --> PX[MCP proxy<br/>tools/list inspection]
    CC --> GW
    PX --> GW
    AG --> GW
    API --> GW

    subgraph GW[ForgeGuard gateway]
        PE[Policy engine<br/>deterministic · ~3 ms]
        ST[Sessions & taint]
        CAP[Capability tokens]
        APR[Approvals]
        INT[Package intel<br/>PyPI · npm · OSV]
        DLP[Secret DLP]
    end

    GW --> DB[(Postgres / SQLite<br/>audit log)]
    GW -- live stream --> UI[Console<br/>events · approvals · policy]
    PE -->|allow| T[Tool executes]
    PE -->|deny| X[Blocked with reason]
    PE -->|ask| APR
```

**How a guarded agent run works:**

```mermaid
sequenceDiagram
    participant GH as GitHub
    participant A as ForgeGuard Agent
    participant G as Gateway (policy)
    participant H as Reviewer

    GH->>A: issue (label "forgeguard" or console)
    A->>G: issue text marked untrusted
    G-->>A: session tainted, capability scoped to workspace
    loop every tool call
        A->>G: read / edit / run / install
        G-->>A: allow · deny (reason) · ask
        G-->>H: approval request (if ask)
    end
    A->>H: diff + tests + security report
    H->>A: approve
    A->>GH: branch + pull request (fork mode for repos you don't own)
```

## Quick start

```bash
# 1. Gateway + console
cd backend && python -m venv .venv && .venv/bin/pip install -e ".[server,dev]"
cp .env.example .env            # set FG_ADMIN_TOKEN, FG_AGENT_TOKEN, GROQ_API_KEY, GITHUB_TOKEN
.venv/bin/forgeguard serve --port 8787

cd ../dashboard && npm install && npm run dev    # http://localhost:5174
```

Then open **Console → Agent runs**, load a repository's issues and click **Fix**. To try it on a safe target, run
`python scripts/create_demo_repo.py`. It creates a small demo repo with four real issues, one of which hides a
prompt-injection attack ([live example](https://github.com/Sumitkumar005/forgeguard-demo-invoicekit)).

### Protect an existing agent

```bash
pip install "git+https://github.com/Sumitkumar005/forgeguard#subdirectory=backend"

# Claude Code: hooks every tool call (local policy, no server needed)
forgeguard init claude-code
# …or report to your gateway
forgeguard init claude-code --server http://localhost:8787 --token <FG_AGENT_TOKEN>

# Any MCP server: wrap it in the proxy
forgeguard mcp-proxy --name github -- npx -y @modelcontextprotocol/server-github

# Evaluate a single call
forgeguard check Bash "pip install reqeusts" -v
```

## Policy as code

```yaml
mode: block                 # audit = log only, then "Learn from activity" generates a least-privilege policy
network:
  allow: [pypi.org, github.com, registry.npmjs.org]
  default: ask
filesystem:
  secrets: [".env", ".ssh/**", "*.pem"]
  readonly: [".github/workflows/**"]
commands:
  ask: ["git push*", "terraform apply*"]
packages:
  cooldown_hours: 72
taint:
  on_taint: { egress_unlisted: deny, shell_network: ask }
```

See the full [default policy](backend/forgeguard/data/default-policy.yaml).

## Configuration

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL (`postgresql://…`) or SQLite (default) |
| `FG_ADMIN_TOKEN` / `FG_AGENT_TOKEN` | console and agent authentication |
| `GROQ_API_KEY`, `GROQ_MODEL` | LLM for the guarded agent (default `openai/gpt-oss-120b`) |
| `GITHUB_TOKEN` | read issues, clone, push branches, open PRs |
| `FG_GITHUB_WEBHOOK_SECRET` | label-to-fix webhook at `/api/github/webhook` |
| `FG_CORS_ORIGINS`, `FG_PUBLIC_URL` | console origin, links in PRs |

## Project layout

```
backend/forgeguard/
  engine/    policy engine: commands, paths, DLP, injection heuristics, package intel
  server/    control-plane API, sessions, approvals, capabilities, attack simulator
  agent/     guarded GitHub issue agent (Groq), workspace, fork-mode PRs
  client/    Claude Code hook, MCP proxy, local/remote backends, CLI
dashboard/   console and landing page (React, TypeScript)
examples/    demo repository and issues
```

## Tests

```bash
cd backend && pytest -q    # 54 tests: engine, server, agent end-to-end, hook, MCP proxy
```

## Security model & limitations

- Enforcement happens at the **tool-call boundary**. Code inside an allowed process (for example a test suite)
  is not inspected; for untrusted repositories, run the agent inside a container or microVM as well.
- Injection detection is heuristic and only decides when a session becomes tainted. The policy is the boundary.
- The live event stream is in-process, so run a single gateway replica.

## License

MIT
