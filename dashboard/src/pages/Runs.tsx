import { motion } from "framer-motion";
import { ArrowRight, Bot, CircleDot, GitPullRequest, Loader2, MessageSquare, Search, ShieldAlert, Sparkles } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, type GhIssue, type Integrations, type Run, type RunStatus } from "../lib/api";
import { useStream } from "../lib/auth";
import { BrandIcon } from "../components/Brand";
import { Card, Empty, PageHeader, cx, timeAgo } from "../components/ui";

const STATUS: Record<RunStatus, [string, string]> = {
  queued: ["Queued", "bg-zinc-500/15 text-zinc-300"],
  preparing: ["Cloning", "bg-sky-500/15 text-sky-300"],
  running: ["Working", "bg-sky-500/15 text-sky-300"],
  awaiting_approval: ["Needs approval", "bg-amber-500/15 text-amber-300"],
  review: ["Ready for review", "bg-brand-500/15 text-brand-300"],
  no_changes: ["No changes", "bg-zinc-500/15 text-zinc-400"],
  pr_opened: ["PR opened", "bg-emerald-500/15 text-emerald-300"],
  approved: ["Approved", "bg-emerald-500/15 text-emerald-300"],
  rejected: ["Rejected", "bg-zinc-500/15 text-zinc-400"],
  failed: ["Failed", "bg-red-500/15 text-red-300"],
  cancelled: ["Cancelled", "bg-zinc-500/15 text-zinc-400"],
};
export const LIVE: RunStatus[] = ["queued", "preparing", "running", "awaiting_approval"];

export function RunStatusPill({ s }: { s: RunStatus }) {
  const [label, cls] = STATUS[s] ?? [s, "bg-zinc-700 text-zinc-300"];
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium", cls)}>
      {LIVE.includes(s) && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" />}
      {label}
    </span>
  );
}

export function Runs() {
  const nav = useNavigate();
  const [runs, setRuns] = useState<Run[]>([]);
  const [integ, setInteg] = useState<Integrations | null>(null);
  const [repo, setRepo] = useState(() => localStorageGet("fg_repo") || "");
  const [issues, setIssues] = useState<GhIssue[] | null>(null);
  const [loadingIssues, setLoadingIssues] = useState(false);
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(() => api.runs().then(setRuns, () => undefined), []);
  useEffect(() => {
    void load();
    api.integrations().then(setInteg, () => undefined);
    if (repo) void fetchIssues(repo);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useStream((m) => {
    if (m.type === "run") {
      const r = m.run as Run;
      setRuns((prev) => [r, ...prev.filter((x) => x.id !== r.id)].sort((a, b) => b.created_at - a.created_at));
    }
  }, true);

  async function fetchIssues(r: string) {
    setLoadingIssues(true);
    setErr(null);
    try {
      setIssues(await api.ghIssues(r));
      localStorageSet("fg_repo", r);
    } catch (e) {
      setErr((e as Error).message);
      setIssues(null);
    } finally {
      setLoadingIssues(false);
    }
  }

  const start = async (issue: string) => {
    setBusy(issue);
    setErr(null);
    try {
      const run = await api.createRun(issue);
      nav(`/app/runs/${run.id}`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const ready = integ?.groq.configured;
  return (
    <div>
      <PageHeader
        title="Agent runs"
        sub="Hand a real GitHub issue to the ForgeGuard Agent. It clones the repo, fixes the issue and runs the tests, with every action enforced by your policy, then waits for your review before opening a pull request."
      />
      {integ && (!integ.groq.configured || !integ.github.configured) && (
        <div className="mb-5 flex flex-wrap items-center gap-3 rounded-xl border border-amber-500/25 bg-amber-500/[0.05] px-4 py-3 text-[13px] text-amber-200">
          <ShieldAlert size={16} />
          {!integ.groq.configured ? "GROQ_API_KEY is not set on the gateway, so the agent can't run." : "GITHUB_TOKEN is not set: public repos work, but the agent can't open pull requests."}
          <Link to="/app/integrations" className="ml-auto text-amber-100 underline-offset-2 hover:underline">Configure →</Link>
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
        <Card title="Pick an issue" icon={<BrandIcon name="github" size={14} />}>
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              if (repo.trim()) void fetchIssues(repo.trim());
            }}
            className="flex gap-2"
          >
            <div className="relative flex-1">
              <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-600" />
              <input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/repo   e.g. Sumitkumar005/forgeguard-demo-invoicekit" className="input pl-9" />
            </div>
            <button className="btn-ghost" disabled={loadingIssues || !repo.trim()}>
              {loadingIssues ? <Loader2 size={14} className="animate-spin" /> : "Load issues"}
            </button>
          </form>
          <div className="mt-4 space-y-2">
            {issues === null && !loadingIssues && (
              <Empty>Enter a repository to list its open issues.<br />Any public repo works; your own repos get pull requests.</Empty>
            )}
            {issues?.length === 0 && <Empty>No open issues in {repo}.</Empty>}
            {issues?.map((i, idx) => (
              <motion.div key={i.number} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: idx * 0.03 }}
                className="group flex items-center gap-3 rounded-lg border border-line bg-white/[0.015] px-3.5 py-3 transition-colors hover:border-white/15 hover:bg-white/[0.03]">
                <CircleDot size={15} className="shrink-0 text-emerald-400" />
                <div className="min-w-0 flex-1">
                  <a href={i.url} target="_blank" rel="noreferrer" className="block truncate text-[13.5px] font-medium text-zinc-100 hover:underline">{i.title}</a>
                  <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11.5px] text-zinc-500">
                    <span className="font-mono">#{i.number}</span>
                    {i.user && <span>by {i.user}</span>}
                    {i.comments > 0 && <span className="flex items-center gap-1"><MessageSquare size={11} />{i.comments}</span>}
                    {i.labels.map((l) => <span key={l} className="rounded-full border border-line px-1.5 text-[10.5px] text-zinc-400">{l}</span>)}
                  </div>
                </div>
                <button onClick={() => start(i.url)} disabled={!ready || busy !== null} className="btn-primary shrink-0 px-3 py-1.5 text-[12.5px]">
                  {busy === i.url ? <Loader2 size={13} className="animate-spin" /> : <Sparkles size={13} />} Fix
                </button>
              </motion.div>
            ))}
          </div>
          <div className="hairline my-4" />
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              if (url.trim()) void start(url.trim());
            }}
            className="flex gap-2"
          >
            <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="…or paste an issue URL: https://github.com/owner/repo/issues/12" className="input" />
            <button disabled={!ready || !url.trim() || busy !== null} className="btn-ghost shrink-0">Run <ArrowRight size={13} /></button>
          </form>
          {err && <p className="mt-3 text-[12.5px] text-red-300">{err}</p>}
        </Card>

        <Card title="How a run is protected" icon={<Bot size={14} />}>
          <ol className="space-y-3.5 text-[13px]">
            {[
              ["Issue text is untrusted", "Fetched issue + comments are marked untrusted, so the session starts tainted: no new hosts, network commands need approval."],
              ["Scoped capability", "The run gets a 1-hour capability: file tools and shell inside its workspace only, package registries as the only hosts."],
              ["Every call is checked", "Reads, edits, commands and installs go through the same policy as your other agents, and show up in Live events."],
              ["You approve the result", "Review the diff, tests and blocked actions. Approve to push a branch and open a PR with a security report."],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-3">
                <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-brand-500/10 font-mono text-[11px] text-brand-300 ring-1 ring-brand-500/20">{i + 1}</span>
                <div><div className="font-medium text-zinc-100">{t}</div><div className="mt-0.5 text-zinc-500">{d}</div></div>
              </li>
            ))}
          </ol>
          {integ && (
            <div className="mt-5 flex flex-wrap gap-2 font-mono text-[11px]">
              <span className={cx("rounded-md px-2 py-1 ring-1", integ.groq.configured ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/20" : "bg-red-500/10 text-red-300 ring-red-500/20")}>
                model: {integ.groq.model}
              </span>
              <span className={cx("rounded-md px-2 py-1 ring-1", integ.github.valid ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/20" : "bg-zinc-500/10 text-zinc-400 ring-white/10")}>
                github: {integ.github.login ?? "not connected"}
              </span>
            </div>
          )}
        </Card>
      </div>

      <Card className="mt-5" pad={false} title={`Recent runs`} icon={<GitPullRequest size={14} />}>
        {!runs.length ? (
          <Empty>No runs yet. Pick an issue above.</Empty>
        ) : (
          <div className="divide-y divide-line">
            {runs.map((r) => (
              <Link key={r.id} to={`/app/runs/${r.id}`} className="flex items-center gap-4 px-4 py-3 transition-colors hover:bg-white/[0.02]">
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13.5px] font-medium text-zinc-100">{r.issue_title || `${r.repo}#${r.issue_number}`}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-zinc-500">{r.repo}#{r.issue_number} · {r.trigger} · {timeAgo(r.created_at)}</div>
                </div>
                <div className="hidden gap-4 font-mono text-[11.5px] text-zinc-500 md:flex">
                  <span title="actions checked">{r.checks} checks</span>
                  <span className={r.blocked ? "text-red-300" : ""} title="blocked">{r.blocked} blocked</span>
                  <span>${r.cost_usd.toFixed(4)}</span>
                </div>
                <RunStatusPill s={r.status} />
              </Link>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function localStorageGet(k: string): string | null {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
}
function localStorageSet(k: string, v: string) {
  try {
    localStorage.setItem(k, v);
  } catch {
    /* ignore */
  }
}
