import { CheckCircle2, FileCode2, History, Loader2, Sparkles, XCircle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type Generated, type PolicyVersion } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, PageHeader, cx, timeAgo } from "../components/ui";

export function ModeSwitch({ mode, onChanged }: { mode: "block" | "audit"; onChanged?: () => void }) {
  const { refreshHealth } = useAuth();
  const [busy, setBusy] = useState(false);
  const set = async (m: "block" | "audit") => {
    if (m === mode) return;
    setBusy(true);
    try {
      await api.setMode(m);
      refreshHealth();
      onChanged?.();
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className={cx("flex rounded-lg border border-line bg-ink-900 p-[3px] font-mono text-[11px]", busy && "opacity-60")}>
      {(["block", "audit"] as const).map((m) => (
        <button
          key={m}
          onClick={() => set(m)}
          className={cx("rounded-md px-3 py-1 uppercase", mode === m ? (m === "block" ? "bg-brand-500/20 text-brand-300" : "bg-fuchsia-500/20 text-fuchsia-300") : "text-zinc-500 hover:text-zinc-300")}
        >
          {m}
        </button>
      ))}
    </div>
  );
}

export function PolicyPage() {
  const [versions, setVersions] = useState<PolicyVersion[]>([]);
  const [text, setText] = useState("");
  const [note, setNote] = useState("");
  const [status, setStatus] = useState<{ ok: boolean; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [gen, setGen] = useState<Generated | null>(null);
  const [hours, setHours] = useState(168);

  const load = useCallback(async () => {
    const v = await api.policies();
    setVersions(v);
    const active = v.find((p) => p.active);
    if (active) setText((t) => t || active.yaml);
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const active = versions.find((p) => p.active);

  const validate = async () => {
    const r = await api.validate(text);
    setStatus(r.ok ? { ok: true, msg: `Valid · policy '${r.name}' · mode ${r.mode}` } : { ok: false, msg: r.error ?? "invalid" });
    return r.ok;
  };
  const save = async () => {
    setBusy(true);
    try {
      if (!(await validate())) return;
      await api.savePolicy(text, note || "edited in dashboard", true);
      setStatus({ ok: true, msg: "Saved and activated. Agents get it on their next tool call." });
      setNote("");
      await load();
    } catch (e) {
      setStatus({ ok: false, msg: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };
  const learn = async () => {
    setBusy(true);
    try {
      const g = await api.generatePolicy(hours);
      setGen(g);
      setText(g.yaml);
      setNote(`learned from ${g.events} calls`);
      setStatus({ ok: true, msg: "Generated policy loaded into the editor. Review it, then Save & activate." });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Policy"
        sub="Policy-as-code. Versioned, validated, and applied to every agent instantly. Start in AUDIT to observe, learn a least-privilege policy from real behaviour, then switch to BLOCK."
        right={active && <ModeSwitch mode={active.yaml.match(/^mode:\s*(\w+)/m)?.[1] === "audit" ? "audit" : "block"} onChanged={() => void load()} />}
      />
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Card
          title={active ? `Editing · active: ${active.name} (#${active.id})` : "Policy"}
          icon={<FileCode2 size={14} />}
          right={
            <button onClick={() => active && setText(active.yaml)} className="text-[11px] text-zinc-500 hover:text-zinc-300">
              reset to active
            </button>
          }
        >
          <textarea
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setStatus(null);
            }}
            spellCheck={false}
            rows={30}
            className="input scroll-thin resize-y text-[11.5px] leading-relaxed"
          />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="change note (optional)" className="input max-w-xs" />
            <button onClick={validate} className="btn-ghost">Validate</button>
            <button onClick={save} disabled={busy} className="btn-primary">
              {busy && <Loader2 size={13} className="animate-spin" />} Save & activate
            </button>
            {status && (
              <span className={cx("flex items-center gap-1 text-[12px]", status.ok ? "text-brand-400" : "text-red-300")}>
                {status.ok ? <CheckCircle2 size={13} /> : <XCircle size={13} />} {status.msg}
              </span>
            )}
          </div>
        </Card>
        <div className="space-y-5">
          <Card title="Learn from activity" icon={<Sparkles size={14} />}>
            <p className="text-[12px] leading-relaxed text-zinc-500">
              Builds a least-privilege policy from what your agents actually did: observed tools are allowed, new tools need approval,
              and only observed hosts stay reachable.
            </p>
            <div className="mt-3 flex items-center gap-2">
              <select value={hours} onChange={(e) => setHours(Number(e.target.value))} className="input w-auto">
                <option value={24}>last 24h</option>
                <option value={168}>last 7 days</option>
                <option value={720}>last 30 days</option>
              </select>
              <button onClick={learn} disabled={busy} className="btn-primary"><Sparkles size={13} /> Generate</button>
            </div>
            {gen && (
              <div className="mt-3 space-y-2 text-[11.5px]">
                <div className="text-zinc-400">{gen.events} calls · {gen.tools.length} tools · {gen.hosts.length} hosts</div>
                <div className="flex flex-wrap gap-1">
                  {gen.hosts.slice(0, 12).map((h) => <span key={h.host} className="pill bg-violet-500/10 text-violet-300">{h.host}</span>)}
                </div>
              </div>
            )}
          </Card>
          <Card title="Versions" icon={<History size={14} />} pad={false}>
            <div className="scroll-thin max-h-[420px] divide-y divide-line/60 overflow-y-auto">
              {versions.map((v) => (
                <div key={v.id} className="flex items-center gap-2 px-4 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 font-mono text-[11.5px] text-zinc-200">
                      #{v.id} {v.name}
                      {v.active && <span className="pill bg-brand-500/15 text-brand-300">active</span>}
                    </div>
                    <div className="truncate text-[11px] text-zinc-500">{v.note || "—"} · {timeAgo(v.created_at)}</div>
                  </div>
                  <button onClick={() => setText(v.yaml)} className="text-[11px] text-zinc-500 hover:text-zinc-300">view</button>
                  {!v.active && (
                    <button onClick={() => api.activatePolicy(v.id).then(load)} className="text-[11px] text-brand-400 hover:underline">activate</button>
                  )}
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
