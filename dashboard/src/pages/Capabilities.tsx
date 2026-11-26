import { KeyRound, Loader2, Plus } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Grant } from "../lib/api";
import { Card, CodeBlock, Empty, PageHeader, cx, timeAgo } from "../components/ui";

const split = (s: string) => s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);

export function Capabilities() {
  const [grants, setGrants] = useState<Grant[]>([]);
  const [label, setLabel] = useState("fix-issue-42");
  const [tools, setTools] = useState("Read, Edit, Grep, Glob, Bash");
  const [paths, setPaths] = useState("src/**, tests/**");
  const [hosts, setHosts] = useState("");
  const [ttl, setTtl] = useState(60);
  const [created, setCreated] = useState<Grant | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api.grants().then(setGrants, () => undefined), []);
  useEffect(() => {
    void load();
  }, [load]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const g = await api.createGrant({ label, tools: split(tools), paths: split(paths), hosts: split(hosts), ttl_minutes: ttl || null });
      setCreated(g);
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Capabilities"
        sub="Least privilege per task. A capability token limits an agent to specific tools, paths and hosts, and expires on its own. Anything outside the grant is denied, even if the global policy allows it."
      />
      <div className="grid gap-5 lg:grid-cols-[380px_minmax(0,1fr)]">
        <Card title="New capability" icon={<Plus size={14} />}>
          <form onSubmit={submit} className="space-y-3">
            <div>
              <label className="label">Task label</label>
              <input value={label} onChange={(e) => setLabel(e.target.value)} className="input mt-1" required />
            </div>
            <div>
              <label className="label">Tools (globs)</label>
              <input value={tools} onChange={(e) => setTools(e.target.value)} className="input mt-1" />
            </div>
            <div>
              <label className="label">Paths (globs, workspace-relative)</label>
              <input value={paths} onChange={(e) => setPaths(e.target.value)} className="input mt-1" />
            </div>
            <div>
              <label className="label">Hosts (empty = no network)</label>
              <input value={hosts} onChange={(e) => setHosts(e.target.value)} placeholder="pypi.org, api.github.com" className="input mt-1" />
            </div>
            <div>
              <label className="label">Expires after (minutes)</label>
              <input type="number" min={1} value={ttl} onChange={(e) => setTtl(Number(e.target.value))} className="input mt-1" />
            </div>
            <button disabled={busy} className="btn-primary w-full py-2">
              {busy ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />} Issue capability token
            </button>
          </form>
          {created?.token && (
            <div className="mt-4 rounded-lg border border-brand-500/30 bg-brand-500/[0.05] p-3">
              <div className="mb-1.5 text-[12px] font-semibold text-brand-300">Token for "{created.label}" (shown once)</div>
              <CodeBlock code={`export FORGEGUARD_CAPABILITY=${created.token}`} />
            </div>
          )}
        </Card>
        <Card title="Issued capabilities" pad={false}>
          {!grants.length ? (
            <Empty>No capabilities issued yet.</Empty>
          ) : (
            <div className="divide-y divide-line/60">
              {grants.map((g) => (
                <div key={g.id} className="flex flex-wrap items-center gap-3 px-4 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[12.5px] font-medium text-zinc-100">{g.label}</span>
                      <span className={cx("pill", g.active ? "bg-brand-500/15 text-brand-300" : "bg-zinc-700/40 text-zinc-400")}>
                        {g.revoked ? "revoked" : g.active ? "active" : "expired"}
                      </span>
                    </div>
                    <div className="mt-0.5 font-mono text-[10.5px] text-zinc-500">
                      tools {g.tools.join(",")} · paths {g.paths.join(",")} · hosts {g.hosts.length ? g.hosts.join(",") : "none"}
                    </div>
                    <div className="font-mono text-[10px] text-zinc-600">
                      created {timeAgo(g.created_at)}
                      {g.expires_at && ` · expires ${new Date(g.expires_at * 1000).toLocaleString()}`}
                    </div>
                  </div>
                  {g.active && (
                    <button onClick={() => api.revokeGrant(g.id).then(load)} className="btn border border-red-500/40 text-red-300 hover:bg-red-500/10">
                      Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
