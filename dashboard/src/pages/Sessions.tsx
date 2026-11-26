import { ArrowLeft, Biohazard, Users } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type GuardEvent, type Session } from "../lib/api";
import { useStream } from "../lib/auth";
import { EventTable } from "../components/EventTable";
import { Card, Empty, PageHeader, timeAgo } from "../components/ui";

export function Sessions() {
  const [rows, setRows] = useState<Session[]>([]);
  const load = useCallback(() => api.sessions().then(setRows, () => undefined), []);
  useEffect(() => {
    void load();
  }, [load]);
  useStream((m) => {
    if (m.type === "event" || m.type === "session") {
      const s = m.session as Session;
      setRows((prev) => [s, ...prev.filter((x) => x.key !== s.key)]);
    }
  }, true);
  return (
    <div>
      <PageHeader title="Sessions" sub="One row per agent session. A tainted session has read untrusted content (web pages, issues, poisoned outputs) and runs with reduced privileges." />
      <Card pad={false} title={`${rows.length} sessions`} icon={<Users size={14} />}>
        {!rows.length ? (
          <Empty>No sessions yet.</Empty>
        ) : (
          <table className="w-full text-[12px]">
            <thead className="border-b border-line text-left text-[10px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2 font-medium">Agent / session</th>
                <th className="px-2 py-2 font-medium">State</th>
                <th className="px-2 py-2 text-right font-medium">Checks</th>
                <th className="px-2 py-2 text-right font-medium">Blocked</th>
                <th className="hidden px-2 py-2 text-right font-medium sm:table-cell">Approvals</th>
                <th className="px-4 py-2 text-right font-medium">Last seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line/60">
              {rows.map((s) => (
                <tr key={s.key} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-2">
                    <Link to={`/app/sessions/${encodeURIComponent(s.key)}`} className="block">
                      <div className="font-mono text-[11.5px] text-zinc-200">{s.agent}</div>
                      <div className="truncate font-mono text-[10.5px] text-zinc-500">{s.session_id} {s.cwd && `· ${s.cwd}`}</div>
                    </Link>
                  </td>
                  <td className="px-2 py-2">
                    {s.tainted ? (
                      <span className="pill bg-yellow-500/15 text-yellow-300 ring-1 ring-yellow-500/30"><Biohazard size={10} /> tainted</span>
                    ) : (
                      <span className="pill bg-emerald-500/10 text-emerald-400">clean</span>
                    )}
                  </td>
                  <td className="px-2 py-2 text-right font-mono tabular-nums text-zinc-400">{s.checks}</td>
                  <td className="px-2 py-2 text-right font-mono tabular-nums text-red-300">{s.denied || ""}</td>
                  <td className="hidden px-2 py-2 text-right font-mono tabular-nums text-amber-300 sm:table-cell">{s.asked || ""}</td>
                  <td className="px-4 py-2 text-right font-mono text-[11px] text-zinc-500">{timeAgo(s.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

export function SessionDetail() {
  const { key = "" } = useParams();
  const [s, setS] = useState<Session | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(() => api.session(key).then(setS, (e) => setErr((e as Error).message)), [key]);
  useEffect(() => {
    void load();
  }, [load]);
  useStream((m) => {
    if (m.type === "event" && (m.event as GuardEvent).session_key === key) {
      setS((prev) => prev && { ...prev, ...(m.session as Session), events: [...(prev.events ?? []), m.event as GuardEvent] });
    }
  }, true);
  if (err) return <p className="text-red-300">{err}</p>;
  if (!s) return null;
  const events = [...(s.events ?? [])].reverse();
  return (
    <div>
      <Link to="/app/sessions" className="mb-3 inline-flex items-center gap-1 text-[12px] text-zinc-500 hover:text-zinc-300"><ArrowLeft size={13} /> Sessions</Link>
      <PageHeader
        title={`${s.agent} · ${s.session_id}`}
        sub={s.cwd ?? undefined}
        right={s.tainted && (
          <button onClick={() => api.untaint(s.key).then(() => load())} className="btn-ghost">Clear taint</button>
        )}
      />
      {s.tainted && (
        <div className="mb-4 rounded-xl border border-yellow-500/30 bg-yellow-500/[0.05] p-3">
          <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-yellow-200"><Biohazard size={14} /> Session tainted: privileges reduced</div>
          <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-[11.5px] text-yellow-100/70">
            {s.taint_reasons.slice(-6).map((r, i) => <li key={i}>{r}</li>)}
          </ul>
        </div>
      )}
      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[["checks", s.checks, "text-zinc-100"], ["blocked", s.denied, "text-red-400"], ["approvals", s.asked, "text-amber-300"], ["audit-only", s.audited, "text-fuchsia-300"]].map(([k, v, c]) => (
          <div key={k as string} className="card px-4 py-3">
            <div className="label">{k}</div>
            <div className={`mt-1 font-mono text-[20px] font-semibold ${c}`}>{v}</div>
          </div>
        ))}
      </div>
      <Card pad={false} title="Timeline (newest first)">
        <EventTable events={events} showSession={false} />
      </Card>
    </div>
  );
}
