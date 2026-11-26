# forgeguard

Runtime firewall for AI agents. Policy-enforced tool calls, taint tracking, capability tokens,
human approvals, secret DLP and supply-chain guards (live PyPI / npm / OSV) for Claude Code,
Cursor and any MCP client.

```bash
pip install forgeguard            # client + engine
pip install "forgeguard[server]"  # + control-plane server

forgeguard init claude-code       # protect Claude Code in this project
forgeguard mcp-proxy --name github -- npx -y @modelcontextprotocol/server-github
forgeguard check Bash "pip install reqeusts" -v
forgeguard serve                  # run the control plane
```

See the project README for the full documentation.
