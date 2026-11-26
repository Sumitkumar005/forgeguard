import { Activity, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type GuardEvent } from "../lib/api";
import { useStream } from "../lib/auth";
import { EventTable } from "../components/EventTable";
import { Card, PageHeader, cx } from "../components/ui";

const FILTERS = [
  { key: "", label: "All" },
  { key: "blocked", label: "Blocked & audit" },
  { key: "ask", label: "Approvals" },
  { key: "flag", label: "Flags / taint" },
  { key: "allow", label: "Allowed" },
];

function matches(e: GuardEvent, f: string) {
  if (!f) return true;
  if (f === "blocked") return e.verdict === "deny" || e.verdict === "audit";
  return e.verdict === f;
}

export function Events() {
  const [filter, setFilter] = useState("");
  const [events, setEvents] = useState<GuardEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const load = useCallback(() => {
    api.events({ verdict: filter, limit: 200 }).then(setEvents, () => undefined);
  }, [filter]);
  useEffect(load, [load]);
  const live = useStream((m) => {
    if (paused || m.type !== "event") return;
    const e = m.event as GuardEvent;
    if (matches(e, filter)) setEvents((prev) => [e, ...prev.filter((x) => x.id !== e.id)].slice(0, 300));
  }, true);

  return (
    <div>
      <PageHeader
        title="Live Events"
        sub="The audit trail: every check, every output scan, every hidden MCP tool. Inputs are stored with credentials redacted."
        right={
          <>
            <button onClick={() => setPaused(!paused)} className="btn-ghost">{paused ? "Resume" : "Pause"} stream</button>
            <button onClick={load} className="btn-ghost"><RefreshCw size={13} /> Refresh</button>
          </>
        }
      />
      <div className="mb-3 flex flex-wrap gap-1.5">
        {FILTERS.map((f) => (
          <button
            key={f.key}
            onClick={() => setFilter(f.key)}
            className={cx("rounded-md border px-2.5 py-1 text-[11.5px]", filter === f.key ? "border-zinc-500 bg-ink-800 text-zinc-100" : "border-line text-zinc-500 hover:text-zinc-300")}
          >
            {f.label}
          </button>
        ))}
      </div>
      <Card
        pad={false}
        title={`${events.length} events`}
        icon={<Activity size={14} />}
        right={<span className={cx("font-mono text-[10px]", live && !paused ? "text-brand-400" : "text-zinc-600")}>{paused ? "PAUSED" : live ? "LIVE" : "OFFLINE"}</span>}
      >
        <EventTable events={events} />
      </Card>
    </div>
  );
}
