import { Check, Copy } from "lucide-react";
import { useState, type ReactNode } from "react";
import type { Decision, Severity } from "../lib/api";

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

const VERDICT: Record<string, string> = {
  allow: "bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/25",
  deny: "bg-red-500/15 text-red-400 ring-1 ring-red-500/30",
  ask: "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30",
  pending: "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30",
  audit: "bg-fuchsia-500/15 text-fuchsia-300 ring-1 ring-fuchsia-500/30",
  flag: "bg-yellow-500/10 text-yellow-300 ring-1 ring-yellow-500/25",
  approved: "bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/25",
  denied: "bg-red-500/15 text-red-400 ring-1 ring-red-500/30",
  expired: "bg-zinc-700/40 text-zinc-400 ring-1 ring-zinc-600/40",
};
const VERDICT_LABEL: Record<string, string> = { allow: "allowed", deny: "blocked", ask: "approval", flag: "flagged", audit: "audit" };

export function VerdictPill({ v, raw }: { v: string; raw?: boolean }) {
  return <span className={cx("pill", VERDICT[v] ?? "bg-zinc-800 text-zinc-400")}>{raw ? v : (VERDICT_LABEL[v] ?? v)}</span>;
}

const SEV: Record<Severity, string> = {
  info: "bg-zinc-600",
  low: "bg-sky-500",
  medium: "bg-yellow-400",
  high: "bg-orange-500",
  critical: "bg-red-500",
};
export function SevDot({ s }: { s: Severity }) {
  return <span title={s} className={cx("inline-block h-1.5 w-1.5 shrink-0 rounded-full", SEV[s])} />;
}

const LAYER: Record<string, string> = {
  NET: "text-violet-300 bg-violet-500/10",
  FILE: "text-zinc-300 bg-zinc-500/15",
  PROC: "text-sky-300 bg-sky-500/10",
  PKG: "text-orange-300 bg-orange-500/10",
  DLP: "text-rose-300 bg-rose-500/10",
  TAINT: "text-yellow-300 bg-yellow-500/10",
  CAP: "text-teal-300 bg-teal-500/10",
  MCP: "text-pink-300 bg-pink-500/10",
  TOOL: "text-indigo-300 bg-indigo-500/10",
};
export function LayerBadge({ layer }: { layer: string }) {
  return <span className={cx("pill w-[44px] justify-center", LAYER[layer] ?? "bg-zinc-800 text-zinc-400")}>{layer}</span>;
}

export function Card({ title, icon, right, children, className, pad = true }: {
  title?: ReactNode; icon?: ReactNode; right?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={cx("card", className)}>
      {title && (
        <header className="flex items-center gap-2 border-b border-line px-4 py-2.5">
          {icon && <span className="text-zinc-500">{icon}</span>}
          <h3 className="text-[12.5px] font-semibold text-zinc-200">{title}</h3>
          <div className="ml-auto flex items-center gap-2">{right}</div>
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Kpi({ label, value, sub, tone = "text-zinc-100", icon }: {
  label: string; value: ReactNode; sub?: ReactNode; tone?: string; icon?: ReactNode;
}) {
  return (
    <div className="card flex min-w-0 flex-1 items-start gap-3 px-4 py-3">
      {icon && <div className="mt-0.5 text-zinc-500">{icon}</div>}
      <div className="min-w-0">
        <div className="label truncate">{label}</div>
        <div className={cx("mt-1 font-mono text-[22px] font-semibold tabular-nums leading-none", tone)}>{value}</div>
        {sub && <div className="mt-1.5 truncate text-[11px] text-zinc-500">{sub}</div>}
      </div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="grid place-items-center px-4 py-10 text-center text-[12px] text-zinc-600">{children}</div>;
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const [ok, setOk] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard?.writeText(text);
        setOk(true);
        setTimeout(() => setOk(false), 1200);
      }}
      className="btn-ghost px-2 py-1 text-[11px]"
    >
      {ok ? <Check size={12} className="text-brand-400" /> : <Copy size={12} />}
      {label}
    </button>
  );
}

export function CodeBlock({ code, className }: { code: string; className?: string }) {
  return (
    <div className={cx("relative", className)}>
      <pre className="code pr-12">{code}</pre>
      <div className="absolute right-2 top-2">
        <CopyButton text={code} />
      </div>
    </div>
  );
}

export function DecisionList({ decisions }: { decisions: Decision[] }) {
  return (
    <div className="divide-y divide-line/70">
      {decisions.map((d, i) => (
        <div key={i} className="flex items-start gap-2 py-1.5">
          <VerdictPill v={d.verdict} />
          <LayerBadge layer={d.layer} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <SevDot s={d.severity} />
              <span className="font-mono text-[11px] text-zinc-200">{d.rule}</span>
              {d.target && <span className="truncate font-mono text-[10.5px] text-zinc-500">{d.target}</span>}
            </div>
            <div className="text-[11.5px] text-zinc-400">{d.reason}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

export function timeAgo(ts: number): string {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });

export function PageHeader({ title, sub, right }: { title: string; sub?: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end gap-3">
      <div className="min-w-0">
        <h1 className="text-[20px] font-semibold tracking-tight text-zinc-50">{title}</h1>
        {sub && <p className="mt-1 max-w-3xl text-[12.5px] leading-relaxed text-zinc-500">{sub}</p>}
      </div>
      <div className="ml-auto flex items-center gap-2">{right}</div>
    </div>
  );
}
