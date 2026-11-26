import { Activity, AlertTriangle, BarChart3, Clock, ListChecks, ShieldBan, ShieldCheck, Users } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type GuardEvent, type Overview as O } from "../lib/api";
import { useAuth, useStream } from "../lib/auth";
import { EventTable } from "../components/EventTable";
import { Card, Kpi, PageHeader, cx } from "../components/ui";
import { ModeSwitch } from "./Policy";

export function Overview() {
  const { refreshHealth } = useAuth();
  const [ov, setOv] = useState<O | null>(null);
  const [events, setEvents] = useState<GuardEvent[]>([]);
  const load = useCallback(() => {
    api.overview().then(setOv, () => undefined);
    api.events({ limit: 25 }).then(setEvents, () => undefined);
  }, []);
  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);
  const live = useStream((m) => {
    if (m.type === "event") setEvents((prev) => [m.event as GuardEvent, ...prev.filter((e) => e.id !== (m.event as GuardEvent).id)].slice(0, 25));
    if (m.type === "event" || m.type === "approval" || m.type === "policy") api.overview().then(setOv, () => undefined);
    if (m.type === "policy") refreshHealth();
  }, true);

  const max = Math.max(1, ...(ov?.hourly.map((h) => h.allow + h.deny + h.ask + h.audit) ?? [1]));
  return (
    <div>
      <PageHeader
        title="Overview"
        sub="Every tool call your agents attempted in the last 24 hours, and what the policy did about it."
        right={ov && <ModeSwitch mode={ov.mode} onChanged={load} />}
      />
      <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Kpi label="Tool calls checked" value={ov?.checks_24h ?? "—"} sub={`${ov?.allowed_24h ?? 0} allowed`} icon={<Activity size={16} />} />
        <Kpi label="Blocked" value={ov?.denied_24h ?? "—"} tone="text-red-400" sub={`${ov?.audited_24h ?? 0} audit-only violations`} icon={<ShieldBan size={16} />} />
        <Kpi
          label="Pending approvals"
          value={<Link to="/app/approvals" className="hover:underline">{ov?.approvals_pending ?? "—"}</Link>}
          tone={ov?.approvals_pending ? "text-amber-300" : "text-zinc-100"}
          sub={`${ov?.asked_24h ?? 0} requested today`}
          icon={<ListChecks size={16} />}
        />
        <Kpi label="Tainted sessions" value={ov?.sessions_tainted ?? "—"} tone={ov?.sessions_tainted ? "text-yellow-300" : "text-zinc-100"} sub={`${ov?.sessions_active ?? 0} active / ${ov?.sessions_total ?? 0} total`} icon={<Users size={16} />} />
        <Kpi label="Decision latency" value={ov ? `${ov.latency_p50_ms}ms` : "—"} sub={ov ? `p95 ${ov.latency_p95_ms}ms` : ""} icon={<Clock size={16} />} />
      </div>
      <div className="mb-5 grid gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Card title="Decisions per hour" icon={<BarChart3 size={14} />} right={
          <div className="flex gap-3 font-mono text-[10px] text-zinc-500">
            <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-emerald-500/70" />allow</span>
            <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-amber-400/80" />ask</span>
            <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-fuchsia-400/80" />audit</span>
            <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-sm bg-red-500/80" />deny</span>
          </div>
        }>
          <div className="flex h-40 items-end gap-1">
            {(ov?.hourly ?? Array.from({ length: 24 }, (_, i) => ({ start: i, allow: 0, deny: 0, ask: 0, audit: 0 }))).map((h) => {
              const total = h.allow + h.deny + h.ask + h.audit;
              return (
                <div key={h.start} className="group relative flex h-full flex-1 flex-col justify-end" title={`${new Date(h.start * 1000).getHours()}:00 · ${total} calls`}>
                  <div className="flex w-full flex-col-reverse overflow-hidden rounded-sm" style={{ height: `${(total / max) * 100}%`, minHeight: total ? 3 : 1 }}>
                    <div className="bg-emerald-500/60" style={{ flex: h.allow }} />
                    <div className="bg-amber-400/80" style={{ flex: h.ask }} />
                    <div className="bg-fuchsia-400/80" style={{ flex: h.audit }} />
                    <div className="bg-red-500/80" style={{ flex: h.deny }} />
                    {!total && <div className="h-px bg-line" />}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="mt-1 flex justify-between font-mono text-[9.5px] text-zinc-600"><span>-24h</span><span>now</span></div>
        </Card>
        <Card title="Top rules triggered" icon={<AlertTriangle size={14} />}>
          {ov?.top_rules.length ? (
            <div className="space-y-2">
              {ov.top_rules.map((r) => (
                <div key={r.rule}>
                  <div className="flex justify-between font-mono text-[11px]">
                    <span className="text-zinc-300">{r.rule}</span>
                    <span className="text-zinc-500">{r.count}</span>
                  </div>
                  <div className="mt-1 h-1 rounded bg-ink-800">
                    <div className="h-1 rounded bg-red-500/60" style={{ width: `${(r.count / ov.top_rules[0].count) * 100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="flex items-center gap-2 text-[12px] text-zinc-500"><ShieldCheck size={14} className="text-brand-400" /> Nothing blocked or flagged yet.</div>
          )}
        </Card>
      </div>
      <Card
        pad={false}
        title="Live activity"
        icon={<Activity size={14} />}
        right={
          <span className={cx("flex items-center gap-1.5 font-mono text-[10px]", live ? "text-brand-400" : "text-zinc-600")}>
            <span className={cx("h-1.5 w-1.5 rounded-full", live ? "animate-pulsering bg-brand-500" : "bg-zinc-600")} />
            {live ? "LIVE" : "OFFLINE"}
          </span>
        }
      >
        <EventTable events={events} empty="No agent activity yet. Connect an agent (see Connect an Agent) and its tool calls stream in here." />
      </Card>
    </div>
  );
}
