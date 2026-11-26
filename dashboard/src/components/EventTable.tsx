import { ChevronRight } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import type { GuardEvent } from "../lib/api";
import { DecisionList, Empty, SevDot, VerdictPill, clock, cx } from "./ui";

export function EventTable({ events, showSession = true, empty }: { events: GuardEvent[]; showSession?: boolean; empty?: string }) {
  const [open, setOpen] = useState<number | null>(null);
  if (!events.length) return <Empty>{empty ?? "No events yet."}</Empty>;
  return (
    <div className="divide-y divide-line/70">
      {events.map((e) => (
        <div key={e.id} className={cx("animate-rowin", (e.verdict === "deny" || e.verdict === "audit") && "bg-red-500/[0.03]")}>
          <button onClick={() => setOpen(open === e.id ? null : e.id)} className="flex w-full items-center gap-2.5 px-4 py-2 text-left hover:bg-white/[0.02]">
            <span className="w-[58px] shrink-0 font-mono text-[10.5px] tabular-nums text-zinc-600">{clock(e.ts)}</span>
            <span className="w-[78px] shrink-0"><VerdictPill v={e.verdict} /></span>
            <SevDot s={e.severity} />
            <span className="w-[150px] shrink-0 truncate font-mono text-[11px] text-indigo-300" title={e.tool}>{e.tool}</span>
            <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-zinc-300" title={e.summary}>
              {e.phase !== "pre" && <span className="mr-1 text-yellow-400/80">[{e.phase === "post" ? "output" : "tools/list"}]</span>}
              {e.summary}
            </span>
            <span className="hidden w-[170px] shrink-0 truncate text-right font-mono text-[10.5px] text-amber-200/70 md:block">
              {e.verdict !== "allow" ? e.rule : ""}
            </span>
            {showSession && (
              <span className="hidden w-[120px] shrink-0 truncate text-right font-mono text-[10px] text-zinc-600 xl:block">{e.agent}</span>
            )}
            <ChevronRight size={13} className={cx("shrink-0 text-zinc-600 transition-transform", open === e.id && "rotate-90")} />
          </button>
          {open === e.id && (
            <div className="grid gap-3 border-t border-line/60 bg-ink-950/60 px-4 py-3 lg:grid-cols-2">
              <div>
                <div className="label mb-1">Decision</div>
                <p className="mb-2 text-[12px] text-zinc-300">{e.reason}</p>
                <DecisionList decisions={e.decisions} />
              </div>
              <div className="min-w-0">
                <div className="label mb-1 flex items-center gap-2">
                  Input (secrets redacted)
                  {showSession && (
                    <Link to={`/app/sessions/${encodeURIComponent(e.session_key)}`} className="ml-auto normal-case tracking-normal text-brand-400 hover:underline">
                      open session →
                    </Link>
                  )}
                </div>
                <pre className="code max-h-64">{JSON.stringify(e.input, null, 2)}</pre>
                <div className="mt-1.5 font-mono text-[10.5px] text-zinc-600">
                  event #{e.id} · {e.latency_ms}ms · session {e.session_key}
                </div>
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
