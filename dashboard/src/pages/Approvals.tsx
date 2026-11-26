import { Check, Clock, ListChecks, X } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type Approval } from "../lib/api";
import { useStream } from "../lib/auth";
import { Card, Empty, PageHeader, VerdictPill, timeAgo } from "../components/ui";

function Countdown({ until }: { until: number }) {
  const [now, setNow] = useState(Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, []);
  const left = Math.max(0, Math.round(until - now));
  return <span className="font-mono tabular-nums">{left}s</span>;
}

export function Approvals() {
  const [items, setItems] = useState<Approval[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const load = useCallback(() => api.approvals().then(setItems, () => undefined), []);
  useEffect(() => {
    void load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [load]);
  useStream((m) => {
    if (m.type === "approval") {
      const a = m.approval as Approval;
      setItems((prev) => [a, ...prev.filter((x) => x.id !== a.id)]);
    }
  }, true);

  const decide = async (id: string, approve: boolean) => {
    setBusy(id);
    try {
      const a = await api.decide(id, approve);
      setItems((prev) => prev.map((x) => (x.id === id ? a : x)));
    } finally {
      setBusy(null);
    }
  };

  const now = Date.now() / 1000;
  const pending = items.filter((a) => a.status === "pending" && a.expires_at > now);
  const history = items.filter((a) => !(a.status === "pending" && a.expires_at > now));

  return (
    <div>
      <PageHeader
        title="Approvals"
        sub="Risky actions pause here. The agent is waiting while you decide; on timeout the policy's on_timeout applies (deny by default)."
      />
      <div className="mb-6 space-y-3">
        {!pending.length && (
          <div className="card"><Empty><ListChecks size={18} className="mb-2 text-zinc-600" />No actions waiting for approval.</Empty></div>
        )}
        {pending.map((a) => (
          <div key={a.id} className="animate-rowin rounded-xl border border-amber-500/40 bg-amber-500/[0.05] p-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="pill bg-amber-500/20 text-amber-300">awaiting decision</span>
              <span className="font-mono text-[12px] text-indigo-300">{a.tool}</span>
              <span className="font-mono text-[11px] text-zinc-500">{a.agent} · {a.session_key.split(":").slice(1).join(":")}</span>
              <span className="ml-auto flex items-center gap-1 text-[11.5px] text-amber-200"><Clock size={12} /> <Countdown until={a.expires_at} /></span>
            </div>
            <pre className="code mt-2.5 whitespace-pre-wrap break-all">{a.summary}</pre>
            <p className="mt-2 text-[12px] text-zinc-400"><span className="font-mono text-amber-200/80">{a.rule}</span> · {a.reason}</p>
            <div className="mt-3 flex gap-2">
              <button disabled={busy === a.id} onClick={() => decide(a.id, true)} className="btn-primary"><Check size={13} /> Approve once</button>
              <button disabled={busy === a.id} onClick={() => decide(a.id, false)} className="btn border border-red-500/40 text-red-300 hover:bg-red-500/10"><X size={13} /> Deny</button>
            </div>
          </div>
        ))}
      </div>
      <Card pad={false} title="History">
        {!history.length ? (
          <Empty>No decisions yet.</Empty>
        ) : (
          <div className="divide-y divide-line/60">
            {history.map((a) => (
              <div key={a.id} className="flex items-center gap-3 px-4 py-2 text-[12px]">
                <VerdictPill v={a.status === "pending" ? "expired" : a.status} raw />
                <span className="w-[160px] shrink-0 truncate font-mono text-[11px] text-indigo-300">{a.tool}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-zinc-400">{a.summary}</span>
                <span className="shrink-0 text-[11px] text-zinc-500">{a.decided_by ?? ""} · {timeAgo(a.decided_at ?? a.created_at)}</span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
