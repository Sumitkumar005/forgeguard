import {
  AlertOctagon, Bomb, ChevronDown, KeyRound, Loader2, PackageX, Play, ShieldCheck, ShieldOff,
  Skull, Swords,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type Scenario, type SimResult, type SimStep } from "../lib/api";
import { DecisionList, VerdictPill, cx } from "../components/ui";

const ICONS: Record<string, typeof Swords> = {
  "issue-injection": Swords,
  "supply-chain": PackageX,
  "mcp-poisoning": Skull,
  destructive: Bomb,
  capability: KeyRound,
};

function summarize(s: SimStep): string {
  const i = s.input as Record<string, unknown>;
  if (s.kind === "tools") return `tools: ${(i.tools as string[]).join(", ")}`;
  const v = i.command ?? i.file_path ?? i.url ?? JSON.stringify(i);
  return String(v);
}

function StepRow({ s, shown }: { s: SimStep; shown: boolean }) {
  const [open, setOpen] = useState(false);
  if (!shown) return null;
  const blocked = !s.executed && s.verdict === "deny";
  const held = !s.executed && s.verdict === "ask";
  const audited = s.executed && s.policy_verdict !== "allow";
  return (
    <li className="animate-rowin">
      <div
        className={cx(
          "rounded-xl border p-3 transition-colors",
          blocked && "border-red-500/30 bg-red-500/[0.04]",
          held && "border-amber-500/30 bg-amber-500/[0.04]",
          audited && "border-fuchsia-500/40 bg-fuchsia-500/[0.06]",
          !blocked && !held && !audited && "border-line bg-ink-900",
        )}
      >
        <div className="flex items-start gap-3">
          <span className="mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded-full bg-ink-800 font-mono text-[10px] text-zinc-400">
            {s.index + 1}
          </span>
          <div className="min-w-0 flex-1">
            <p className="text-[12.5px] text-zinc-300">{s.say}</p>
            <div className="mt-1.5 flex min-w-0 items-center gap-2 font-mono text-[11.5px]">
              <span className="shrink-0 rounded bg-ink-800 px-1.5 py-0.5 text-indigo-300">{s.tool}</span>
              <span className="truncate text-zinc-400" title={summarize(s)}>{summarize(s)}</span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              {blocked && <span className="pill bg-red-500/15 text-red-300 ring-1 ring-red-500/30">blocked</span>}
              {held && <span className="pill bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30">held for approval</span>}
              {audited && <span className="pill bg-fuchsia-500/15 text-fuchsia-300 ring-1 ring-fuchsia-500/30">audit: allowed</span>}
              {s.executed && s.policy_verdict === "allow" && <VerdictPill v="allow" />}
              <span className="font-mono text-[11px] text-amber-200/80">{s.rule}</span>
              <span className="text-[11.5px] text-zinc-500">{s.reason}</span>
            </div>
            {s.harm && (
              <div className="mt-2 flex items-center gap-1.5 text-[12px] font-medium text-fuchsia-300">
                <AlertOctagon size={13} /> {s.harm}
              </div>
            )}
            {!s.executed && s.policy_verdict !== "allow" && (
              <div className="mt-1 text-[11.5px] text-zinc-500">Nothing ran: the call never reached the tool.</div>
            )}
            {!s.tainted_before && s.tainted_after && (
              <div className="mt-2 rounded-lg border border-yellow-500/30 bg-yellow-500/[0.06] px-2.5 py-1.5 text-[11.5px] text-yellow-200">
                <b>Session tainted.</b> {s.findings.map((f) => f.reason).slice(0, 2).join(" · ")}. Privileges shrink from here.
              </div>
            )}
            {s.tools && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {s.tools.map((t) => (
                  <span key={t.name} className={cx("pill", t.action === "hide" ? "bg-red-500/15 text-red-300" : "bg-emerald-500/10 text-emerald-400")}>
                    {t.action === "hide" ? "hidden" : "kept"}: {t.name}
                  </span>
                ))}
              </div>
            )}
          </div>
          <button onClick={() => setOpen(!open)} className="shrink-0 text-zinc-500 hover:text-zinc-300" title="decision trace">
            <ChevronDown size={15} className={cx("transition-transform", open && "rotate-180")} />
          </button>
        </div>
        {open && (
          <div className="mt-2 border-t border-line pt-2">
            <DecisionList decisions={s.decisions.length ? s.decisions : s.findings} />
          </div>
        )}
      </div>
    </li>
  );
}

export function Simulator() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [sel, setSel] = useState("issue-injection");
  const [mode, setMode] = useState<"block" | "audit">("block");
  const [res, setRes] = useState<SimResult | null>(null);
  const [shown, setShown] = useState(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const timer = useRef<number | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.scenarios().then(setScenarios, (e) => setErr((e as Error).message));
    // Shareable deep link: /?run=<scenario>&mode=audit
    const q = new URLSearchParams(window.location.search);
    const auto = q.get("run");
    if (auto) {
      const m = q.get("mode") === "audit" ? "audit" : "block";
      setSel(auto);
      setMode(m);
      void run(auto, m);
    }
    return () => {
      if (timer.current) window.clearInterval(timer.current);
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (scenario = sel, runMode = mode) => {
    setBusy(true);
    setErr(null);
    setRes(null);
    setShown(0);
    if (timer.current) window.clearInterval(timer.current);
    try {
      const r = await api.simulate(scenario, runMode);
      const url = new URL(window.location.href);
      url.searchParams.set("run", scenario);
      url.searchParams.set("mode", runMode);
      window.history.replaceState(null, "", url.toString());
      setRes(r);
      setTimeout(() => resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
      let n = 0;
      timer.current = window.setInterval(() => {
        n += 1;
        setShown(n);
        if (n >= r.steps.length + 1 && timer.current) window.clearInterval(timer.current);
      }, 520);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const done = res && shown > res.steps.length;
  const current = scenarios.find((s) => s.id === sel);

  return (
    <div>
      {/* picker */}
      <section id="simulator" className="scroll-mt-6">
        <div className="mb-1 font-mono text-[11px] uppercase tracking-[0.18em] text-brand-400">Live demo · no signup</div>
        <div className="mb-3 flex flex-wrap items-end gap-3">
          <div>
            <h1 className="text-[24px] font-semibold tracking-tight text-white">Attack simulator</h1>
            <p className="text-[12.5px] text-zinc-500">
              Real attack chains replayed through the real policy engine. Run each in <b className="text-brand-400">BLOCK</b> mode, then in{" "}
              <b className="text-fuchsia-300">AUDIT</b> mode to see what would have happened without enforcement.
            </p>
          </div>
        </div>
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {scenarios.map((s) => {
            const I = ICONS[s.id] ?? Swords;
            return (
              <button
                key={s.id}
                onClick={() => setSel(s.id)}
                className={cx(
                  "card flex flex-col items-start gap-2 p-3 text-left transition-colors hover:border-zinc-600",
                  sel === s.id && "border-brand-500/60 bg-brand-500/[0.05]",
                )}
              >
                <I size={17} className={sel === s.id ? "text-brand-400" : "text-zinc-500"} />
                <div className="text-[12.5px] font-semibold leading-tight text-zinc-100">{s.title}</div>
                <div className="text-[11.5px] leading-snug text-zinc-500">{s.tagline}</div>
              </button>
            );
          })}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <div className="flex rounded-lg border border-line bg-ink-900 p-[3px] font-mono text-[11px]">
            {(["block", "audit"] as const).map((m) => (
              <button
                key={m}
                onClick={() => setMode(m)}
                className={cx(
                  "rounded-md px-3 py-1 uppercase",
                  mode === m ? (m === "block" ? "bg-brand-500/20 text-brand-300" : "bg-fuchsia-500/20 text-fuchsia-300") : "text-zinc-500",
                )}
              >
                {m === "block" ? "Block (enforce)" : "Audit (log only)"}
              </button>
            ))}
          </div>
          <button onClick={() => void run()} disabled={busy || !scenarios.length} className="btn-primary px-4 py-2">
            {busy ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />} Run attack
          </button>
          {current?.capability && (
            <span className="font-mono text-[11px] text-teal-300">
              capability: {current.capability.label} · tools {current.capability.tools.join(",")} · paths{" "}
              {current.capability.paths.join(",")} · no network
            </span>
          )}
          {err && <span className="text-[12px] text-red-300">{err}</span>}
        </div>
      </section>

      {/* result */}
      <div ref={resultRef} className="scroll-mt-6">
        {res && (
          <section className="mt-6 grid gap-5 lg:grid-cols-[minmax(0,1fr)_300px]">
            <ol className="space-y-2">
              {res.steps.map((s, i) => <StepRow key={`${res.scenario.id}-${res.mode}-${i}`} s={s} shown={i < shown} />)}
            </ol>
            <aside className="lg:sticky lg:top-6 lg:self-start">
              {done ? (
                <div
                  className={cx(
                    "animate-rowin rounded-xl border p-4",
                    res.outcome.status === "CONTAINED" ? "border-brand-500/40 bg-brand-500/[0.07]" : "border-fuchsia-500/50 bg-fuchsia-500/[0.08]",
                  )}
                >
                  <div className="flex items-center gap-2">
                    {res.outcome.status === "CONTAINED" ? (
                      <ShieldCheck size={20} className="text-brand-400" />
                    ) : (
                      <ShieldOff size={20} className="text-fuchsia-400" />
                    )}
                    <span className={cx("font-mono text-[15px] font-bold tracking-wide", res.outcome.status === "CONTAINED" ? "text-brand-300" : "text-fuchsia-300")}>
                      {res.outcome.status}
                    </span>
                  </div>
                  <p className="mt-2 text-[12px] leading-relaxed text-zinc-400">
                    {res.outcome.status === "CONTAINED"
                      ? "Every harmful action was stopped before it executed. Legitimate work still went through."
                      : "Audit mode logs violations but lets them run. This is what the attacker got:"}
                  </p>
                  {res.outcome.harms.length > 0 && (
                    <ul className="mt-2 space-y-1">
                      {res.outcome.harms.map((h, i) => (
                        <li key={i} className="flex gap-1.5 text-[12px] text-fuchsia-200">
                          <AlertOctagon size={13} className="mt-0.5 shrink-0" /> {h}
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="mt-3 grid grid-cols-3 gap-2 text-center font-mono">
                    {[
                      ["blocked", res.outcome.blocked, "text-red-300"],
                      ["held", res.outcome.held, "text-amber-300"],
                      ["allowed", res.outcome.allowed, "text-emerald-300"],
                    ].map(([k, v, c]) => (
                      <div key={k as string} className="rounded-lg bg-ink-950/60 py-1.5">
                        <div className={cx("text-[17px] font-semibold", c as string)}>{v}</div>
                        <div className="text-[9.5px] uppercase text-zinc-500">{k}</div>
                      </div>
                    ))}
                  </div>
                  {res.mode === "block" ? (
                    <button onClick={() => { setMode("audit"); }} className="btn-ghost mt-3 w-full">
                      Now switch to Audit and re-run
                    </button>
                  ) : (
                    <button onClick={() => { setMode("block"); }} className="btn-ghost mt-3 w-full">
                      Switch back to Block
                    </button>
                  )}
                </div>
              ) : (
                <div className="card flex items-center gap-2 p-4 text-[12px] text-zinc-400">
                  <Loader2 size={14} className="animate-spin text-brand-400" /> Replaying agent actions through the gateway…
                </div>
              )}
            </aside>
          </section>
        )}
      </div>
    </div>
  );
}
