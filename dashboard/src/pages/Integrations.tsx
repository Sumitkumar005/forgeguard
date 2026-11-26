import { CheckCircle2, CircleDashed, Cpu, Webhook } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, SERVER_URL, type Integrations as I } from "../lib/api";
import { BrandIcon } from "../components/Brand";
import { CodeBlock, PageHeader, cx } from "../components/ui";

function Tile({ icon, title, ok, status, children }: { icon: ReactNode; title: string; ok: boolean; status: string; children: ReactNode }) {
  return (
    <div className="card p-5">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-xl border border-line bg-white/[0.04] text-zinc-200">{icon}</div>
        <div className="min-w-0 flex-1">
          <div className="text-[14.5px] font-semibold text-white">{title}</div>
          <div className={cx("flex items-center gap-1.5 text-[12px]", ok ? "text-emerald-300" : "text-zinc-500")}>
            {ok ? <CheckCircle2 size={12} /> : <CircleDashed size={12} />} {status}
          </div>
        </div>
      </div>
      <div className="mt-4 space-y-3 text-[12.5px] leading-relaxed text-zinc-400">{children}</div>
    </div>
  );
}

export function Integrations() {
  const [i, setI] = useState<I | null>(null);
  useEffect(() => {
    api.integrations().then(setI, () => undefined);
  }, []);
  const hook = i?.webhook.url.startsWith("/") ? `${SERVER_URL}${i.webhook.url}` : i?.webhook.url ?? "";
  return (
    <div>
      <PageHeader title="Integrations" sub="Everything is configured with environment variables on the gateway (Railway → Variables, or backend/.env locally). Secrets never reach the browser." />
      <div className="grid gap-5 lg:grid-cols-2">
        <Tile icon={<Cpu size={18} />} title="Groq · LLM for the agent" ok={!!i?.groq.configured} status={i?.groq.configured ? `Connected · ${i.groq.model}` : "Not configured"}>
          <p>Powers ForgeGuard Agent. <code className="text-zinc-300">openai/gpt-oss-120b</code> resolves typical issues for about $0.002.</p>
          <CodeBlock code={`GROQ_API_KEY=gsk_…\nGROQ_MODEL=openai/gpt-oss-120b`} />
        </Tile>
        <Tile icon={<BrandIcon name="github" size={18} />} title="GitHub" ok={!!i?.github.valid}
          status={i?.github.valid ? `Connected as ${i.github.login}` : i?.github.configured ? "Token invalid" : "Not configured (public repos only)"}>
          <p>Reads issues, clones private repos, pushes the fix branch and opens the pull request. Use a fine-grained token with <b className="text-zinc-300">Contents</b>, <b className="text-zinc-300">Issues</b> and <b className="text-zinc-300">Pull requests</b> read/write on the repos you want the agent to work on.</p>
          <CodeBlock code="GITHUB_TOKEN=github_pat_…" />
          {i?.github.scopes && <p className="font-mono text-[11px] text-zinc-500">scopes: {i.github.scopes}</p>}
        </Tile>
        <Tile icon={<Webhook size={18} />} title="GitHub webhook · label to fix" ok={!!i?.webhook.configured} status={i?.webhook.configured ? "Secret configured" : "Not configured"}>
          <p>In your repo: <b className="text-zinc-300">Settings → Webhooks → Add webhook</b>. Content type <code className="text-zinc-300">application/json</code>, events <b className="text-zinc-300">Issues</b> and <b className="text-zinc-300">Issue comments</b>.</p>
          <CodeBlock code={`Payload URL:  ${hook}\nSecret:       <same value as FG_GITHUB_WEBHOOK_SECRET>`} />
          <p>Then label an issue <code className="rounded bg-brand-500/15 px-1 text-brand-300">{i?.webhook.label ?? "forgeguard"}</code> or comment <code className="text-zinc-300">/forgeguard fix</code>: a run starts automatically and appears in <Link to="/app/runs" className="text-brand-400 hover:underline">Agent runs</Link>.</p>
          <CodeBlock code={`FG_GITHUB_WEBHOOK_SECRET=<random string>\nFG_PUBLIC_URL=${SERVER_URL}`} />
        </Tile>
        <Tile icon={<BrandIcon name="claude" size={18} />} title="Claude Code, Cursor & MCP clients" ok status="Client-side, no server config needed">
          <p>Install the client next to the agent and point it at this gateway with the agent token (<code className="text-zinc-300">FG_AGENT_TOKEN</code>).</p>
          <CodeBlock code={`forgeguard init claude-code --server ${SERVER_URL} --token <FG_AGENT_TOKEN>`} />
          <Link to="/app/connect" className="text-brand-400 hover:underline">Full setup guide →</Link>
        </Tile>
      </div>
    </div>
  );
}
