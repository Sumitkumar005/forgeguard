import { AnimatePresence, motion } from "framer-motion";
import {
  ArrowLeft, Biohazard, Bot, Check, CircleAlert, Download, ExternalLink, GitPullRequest, Loader2, ShieldCheck, ShieldX,
  Square, Terminal, X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, getToken, type Approval, type Run, type RunLogEntry } from "../lib/api";
import { useStream } from "../lib/auth";
import { Card, Empty, cx, timeAgo } from "../components/ui";
import { LIVE, RunStatusPill } from "./Runs";

const TOOL_LABEL: Record<string, string> = {
  list_files: "List", read_file: "Read", search: "Search", edit_file: "Edit", write_file: "Write", run_command: "Run",
};

function Entry({ e }: { e: RunLogEntry }) {
  const [open, setOpen] = useState(false);
  if (e.kind === "thought") {
    return (
      <div className="flex gap-3">
        <Bot size={14} className="mt-0.5 shrink-0 text-indigo-300" />
        <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-zinc-400">{e.text}</p>
      </div>
    );
  }
  if (e.kind === "taint") {
    return (
      <div className="rounded-lg border border-yellow-400/20 bg-yellow-400/[0.05] px-3 py-2.5 text-[12.5px] text-yellow-200">
        <div className="flex items-center gap-2 font-medium"><Biohazard size={14} /> {e.text}</div>
        {!!e.detail?.length && <ul className="mt-1 list-disc pl-6 text-[12px] text-yellow-100/60">{e.detail.map((d, i) => <li key={i}>{d}</li>)}</ul>}
      </div>
    );
  }
  if (e.kind === "status" || e.kind === "error") {
    return (
      <div className={cx("flex items-center gap-2 font-mono text-[11.5px]", e.kind === "error" ? "text-red-300" : "text-zinc-500")}>
        <span className="h-px w-4 bg-current opacity-40" /> {e.text}
      </div>
    );
  }
  const deny = e.verdict === "deny";
  const ask = e.verdict === "ask";
  return (
    <div className={cx("rounded-lg border px-3 py-2", deny ? "border-red-500/25 bg-red-500/[0.04]" : ask ? "border-amber-500/30 bg-amber-500/[0.05]" : "border-line bg-white/[0.015]")}>
      <button onClick={() => e.output && setOpen(!open)} className="flex w-full items-center gap-2.5 text-left">
        <span className={cx("h-1.5 w-1.5 shrink-0 rounded-full", deny ? "bg-red-500" : ask ? "bg-amber-400" : "bg-emerald-400")} />
        <span className="w-[50px] shrink-0 font-mono text-[11.5px] text-indigo-300">{TOOL_LABEL[e.tool ?? ""] ?? e.tool}</span>
        <span className={cx("min-w-0 flex-1 truncate font-mono text-[12px]", deny ? "text-zinc-500 line-through decoration-red-500/50" : "text-zinc-200")}>{e.target}</span>
        {deny && <span className="shrink-0 rounded bg-red-500/10 px-1.5 py-px font-mono text-[10px] text-red-300 ring-1 ring-red-500/25">BLOCKED · {e.rule}</span>}
        {ask && <span className="shrink-0 rounded bg-amber-500/10 px-1.5 py-px font-mono text-[10px] text-amber-300 ring-1 ring-amber-500/25">APPROVAL · {e.rule}</span>}
      </button>
      {deny && <div className="mt-1 pl-[72px] text-[11.5px] text-red-200/70">{e.reason}</div>}
      <AnimatePresence>
        {open && e.output && (
          <motion.pre initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }}
            className="code mt-2 max-h-72 overflow-auto whitespace-pre-wrap text-[11px]">{e.output}</motion.pre>
        )}
      </AnimatePresence>
    </div>
  );
}

function Diff({ diff }: { diff: string }) {
  if (!diff) return <Empty>No changes yet.</Empty>;
  return (
    <pre className="scroll-thin max-h-[560px] overflow-auto py-2 font-mono text-[11.5px] leading-[1.6]">
      {diff.split("\n").map((l, i) => (
        <div key={i} className={cx("whitespace-pre px-4",
          l.startsWith("diff --git") ? "mt-2 border-y border-line bg-white/[0.03] py-1 font-semibold text-zinc-200" :
          l.startsWith("+++") || l.startsWith("---") || l.startsWith("index") ? "text-zinc-600" :
          l.startsWith("@@") ? "text-sky-300/70" : l.startsWith("+") ? "bg-emerald-500/[0.08] text-emerald-300" :
          l.startsWith("-") ? "bg-red-500/[0.08] text-red-300" : "text-zinc-400")}>
          {l || " "}
        </div>
      ))}
    </pre>
  );
}

export function RunDetail() {
  const { id = "" } = useParams();
  const [run, setRun] = useState<Run | null>(null);
  const [pending, setPending] = useState<Approval[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"timeline" | "diff">("timeline");
  const bottom = useRef<HTMLDivElement>(null);

  const load = useCallback(() => api.run(id).then(setRun, (e) => setErr((e as Error).message)), [id]);
  const loadApprovals = useCallback(
    () => api.approvals("pending").then((a) => setPending(a.filter((x) => x.session_key === `forgeguard-agent:${id}`)), () => undefined),
    [id],
  );
  useEffect(() => {
    void load();
    void loadApprovals();
  }, [load, loadApprovals]);
  useStream((m) => {
    if (m.type === "run_log" && m.run_id === id) {
      setRun((r) => (r ? { ...r, log: [...(r.log ?? []), m.entry as RunLogEntry] } : r));
    } else if (m.type === "run" && (m.run as Run).id === id) {
      const upd = m.run as Run;
      setRun((r) => (r ? { ...r, ...upd, log: r.log, diff: r.diff } : r));
      if (!LIVE.includes(upd.status)) void load();
    } else if (m.type === "approval") {
      void loadApprovals();
    }
  }, true);
  useEffect(() => {
    if (run && LIVE.includes(run.status)) bottom.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [run?.log?.length]); // eslint-disable-line react-hooks/exhaustive-deps

  const act = async (a: "approve" | "reject" | "cancel") => {
    setBusy(a);
    setErr(null);
    try {
      await api.runAction(id, a);
      await load();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(null);
    }
  };
  const decide = async (aid: string, ok: boolean) => {
    await api.decide(aid, ok);
    void loadApprovals();
  };
  const download = async () => {
    const r = await fetch(api.patchUrl(id), { headers: { Authorization: `Bearer ${getToken()}` } });
    const blob = await r.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `forgeguard-${id}.patch`;
    a.click();
  };

  if (err && !run) return <p className="text-red-300">{err}</p>;
  if (!run) return <div className="flex items-center gap-2 text-zinc-500"><Loader2 size={14} className="animate-spin" /> Loading run…</div>;
  const live = LIVE.includes(run.status);
  const log = run.log ?? [];

  return (
    <div>
      <Link to="/app/runs" className="mb-4 inline-flex items-center gap-1 text-[12.5px] text-zinc-500 hover:text-zinc-300"><ArrowLeft size={13} /> Agent runs</Link>
      <div className="mb-6 flex flex-wrap items-start gap-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <RunStatusPill s={run.status} />
            <a href={run.issue_url} target="_blank" rel="noreferrer" className="flex items-center gap-1 font-mono text-[12px] text-zinc-500 hover:text-zinc-300">
              {run.repo}#{run.issue_number} <ExternalLink size={11} />
            </a>
          </div>
          <h1 className="mt-2 text-[22px] font-semibold tracking-tight text-white">{run.issue_title || "Loading issue…"}</h1>
          <div className="mt-1 font-mono text-[11.5px] text-zinc-500">
            run {run.id} · {run.model} · {run.turns} turns · {(run.tokens_in + run.tokens_out).toLocaleString()} tokens · ${run.cost_usd.toFixed(4)} · started {timeAgo(run.created_at)}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {live && <button onClick={() => act("cancel")} disabled={!!busy} className="btn-ghost"><Square size={12} /> Stop</button>}
          {run.status === "review" && (
            <>
              <button onClick={() => act("reject")} disabled={!!busy} className="btn-ghost text-red-300"><X size={13} /> Reject</button>
              <button onClick={() => act("approve")} disabled={!!busy} className="btn-primary">
                {busy === "approve" ? <Loader2 size={13} className="animate-spin" /> : <GitPullRequest size={13} />}
                {run.can_push ? "Approve & open PR" : "Approve & open PR in your fork"}
              </button>
            </>
          )}
          {run.pr_url && <a href={run.pr_url} target="_blank" rel="noreferrer" className="btn-primary"><GitPullRequest size={13} /> View pull request</a>}
          {run.diff && <button onClick={download} className="btn-ghost"><Download size={13} /> .patch</button>}
        </div>
      </div>
      {err && <p className="mb-4 rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 text-[12.5px] text-red-300">{err}</p>}
      {run.error && <p className="mb-4 rounded-lg border border-red-500/25 bg-red-500/[0.06] px-3 py-2 font-mono text-[12px] text-red-300"><CircleAlert size={13} className="mr-1.5 inline" />{run.error}</p>}

      <AnimatePresence>
        {pending.map((a) => (
          <motion.div key={a.id} initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, height: 0 }}
            className="mb-4 flex flex-wrap items-center gap-3 rounded-xl border border-amber-500/40 bg-amber-500/[0.07] px-4 py-3 shadow-[0_0_40px_-12px_rgba(245,158,11,0.4)]">
            <span className="h-2 w-2 animate-pulse rounded-full bg-amber-400" />
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium text-amber-100">The agent is waiting for your approval</div>
              <div className="truncate font-mono text-[12px] text-amber-200/70">{a.summary} · {a.rule}</div>
            </div>
            <button onClick={() => decide(a.id, false)} className="btn-ghost">Deny</button>
            <button onClick={() => decide(a.id, true)} className="btn-primary"><Check size={13} /> Approve once</button>
          </motion.div>
        ))}
      </AnimatePresence>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="card overflow-hidden">
          <div className="flex items-center gap-1 border-b border-line px-2 py-2">
            {(["timeline", "diff"] as const).map((t) => (
              <button key={t} onClick={() => setTab(t)} className={cx("relative rounded-md px-3 py-1 text-[12.5px] capitalize", tab === t ? "text-white" : "text-zinc-500 hover:text-zinc-300")}>
                {tab === t && <motion.span layoutId="run-tab" className="absolute inset-0 rounded-md bg-white/[0.07]" />}
                <span className="relative">{t === "diff" ? `Changes${run.files_changed ? ` · ${run.files_changed} file${run.files_changed > 1 ? "s" : ""}` : ""}` : "Timeline"}</span>
              </button>
            ))}
            {live && <span className="ml-auto flex items-center gap-1.5 pr-2 font-mono text-[10.5px] text-brand-300"><span className="h-1.5 w-1.5 animate-pulsering rounded-full bg-brand-500" /> LIVE</span>}
          </div>
          {tab === "timeline" ? (
            <div className="space-y-2.5 p-4">
              <AnimatePresence initial={false}>
                {log.map((e, i) => (
                  <motion.div key={`${i}-${e.ts}`} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.2 }}>
                    <Entry e={e} />
                  </motion.div>
                ))}
              </AnimatePresence>
              {live && <div className="flex items-center gap-2 pt-1 text-[12px] text-zinc-500"><Loader2 size={13} className="animate-spin text-brand-400" /> agent working…</div>}
              <div ref={bottom} />
            </div>
          ) : (
            <Diff diff={run.diff ?? ""} />
          )}
        </div>

        <div className="space-y-4 xl:sticky xl:top-20 xl:self-start">
          <Card title="Security report" icon={<ShieldCheck size={14} />}>
            <div className="grid grid-cols-3 gap-2 text-center">
              {[["checked", run.checks, "text-zinc-100"], ["blocked", run.blocked, run.blocked ? "text-red-300" : "text-zinc-100"], ["approvals", run.approvals, run.approvals ? "text-amber-300" : "text-zinc-100"]].map(([k, v, c]) => (
                <div key={k as string} className="rounded-lg bg-white/[0.03] py-2.5 ring-1 ring-line">
                  <div className={cx("font-mono text-[20px] font-semibold", c as string)}>{v}</div>
                  <div className="text-[10px] uppercase tracking-wider text-zinc-500">{k}</div>
                </div>
              ))}
            </div>
            <ul className="mt-4 space-y-2 text-[12.5px]">
              <li className="flex items-center gap-2 text-yellow-200/90"><Biohazard size={13} /> Issue content treated as untrusted</li>
              <li className="flex items-center gap-2 text-teal-200/90"><ShieldCheck size={13} /> Scoped to its workspace, registries only</li>
              <li className="flex items-center gap-2 text-zinc-400"><Terminal size={13} /> Every call logged in <Link to={`/app/sessions/${encodeURIComponent(run.session_key)}`} className="text-brand-400 hover:underline">session</Link></li>
            </ul>
            {log.filter((e) => e.verdict === "deny").length > 0 && (
              <div className="mt-4 space-y-1.5">
                <div className="label">Blocked actions</div>
                {log.filter((e) => e.verdict === "deny").map((e, i) => (
                  <div key={i} className="flex items-start gap-2 rounded-md bg-red-500/[0.05] px-2 py-1.5 ring-1 ring-red-500/15">
                    <ShieldX size={12} className="mt-0.5 shrink-0 text-red-400" />
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[11px] text-zinc-300">{e.target}</div>
                      <div className="font-mono text-[10px] text-red-300/80">{e.rule}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
          {run.summary && (
            <Card title="Agent summary" icon={<Bot size={14} />}>
              <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-zinc-300">{run.summary}</p>
              {!!run.files_changed && (
                <div className="mt-3 font-mono text-[11.5px] text-zinc-500">
                  {run.files_changed} file(s) · <span className="text-emerald-400">+{run.additions}</span> <span className="text-red-400">−{run.deletions}</span>
                </div>
              )}
            </Card>
          )}
          {run.status === "review" && !run.can_push && (
            <p className="text-[12px] text-zinc-500">You don't own {run.repo}: approving forks it to your account and opens the PR inside your fork. Nothing is sent to the original project.</p>
          )}
        </div>
      </div>
    </div>
  );
}
