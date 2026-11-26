import { AnimatePresence, motion } from "framer-motion";
import {
  Activity, Bell, BookOpen, Bot, FileCode2, FlaskConical, KeyRound, LayoutDashboard, ListChecks, Lock, LogOut, Menu,
  Plug, Swords, Users, X,
} from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { api, REPO_URL, SERVER_URL } from "../lib/api";
import { useAuth, useStream } from "../lib/auth";
import { BrandIcon, Logo, LogoMark } from "./Brand";
import { cx } from "./ui";

type Item = { to: string; label: string; icon: typeof Swords; end?: boolean; badge?: number; open?: boolean };

function NavItem({ to, label, icon: Icon, end, badge, onClick }: Item & { onClick?: () => void }) {
  return (
    <NavLink
      to={to}
      end={end}
      onClick={onClick}
      className={({ isActive }) =>
        cx(
          "group relative flex items-center gap-2.5 rounded-lg px-2.5 py-[7px] text-[13px] font-medium transition-colors",
          isActive ? "text-white" : "text-zinc-400 hover:bg-white/[0.04] hover:text-zinc-100",
        )
      }
    >
      {({ isActive }) => (
        <>
          {isActive && (
            <motion.span layoutId="nav-active" className="absolute inset-0 rounded-lg bg-white/[0.07] ring-1 ring-white/[0.06]"
              transition={{ type: "spring", stiffness: 500, damping: 40 }} />
          )}
          <Icon size={15} className={cx("relative", isActive ? "text-brand-400" : "text-zinc-500 group-hover:text-zinc-300")} />
          <span className="relative">{label}</span>
          {!!badge && (
            <span className="relative ml-auto rounded-full bg-brand-500 px-1.5 text-[10.5px] font-semibold leading-[18px] text-white">{badge}</span>
          )}
        </>
      )}
    </NavLink>
  );
}

function Group({ title, items, close, locked }: { title: string; items: Item[]; close: () => void; locked?: boolean }) {
  return (
    <div className="flex flex-col gap-0.5">
      <div className="flex items-center gap-1.5 px-2.5 pb-1 text-[10.5px] font-medium uppercase tracking-[0.12em] text-zinc-600">
        {title} {locked && <Lock size={9} />}
      </div>
      {items.map((n) => <NavItem key={n.to} {...n} onClick={close} />)}
    </div>
  );
}

export function Layout() {
  const { health, healthError, admin, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(0);
  const loc = useLocation();
  const close = () => setOpen(false);

  useEffect(() => {
    if (!admin) return;
    api.approvals("pending").then((a) => setPending(a.length), () => undefined);
  }, [admin, loc.pathname]);
  useStream((m) => {
    if (m.type === "approval") api.approvals("pending").then((a) => setPending(a.length), () => undefined);
  }, admin);

  const locked = !admin;
  const sidebar = (
    <div className="flex h-full flex-col gap-6 px-3 py-4">
      <Link to="/" className="px-1.5"><Logo /></Link>
      <Group title="Agent" items={[{ to: "/app/runs", label: "Agent runs", icon: Bot }]} close={close} locked={locked} />
      <Group title="Firewall" close={close} locked={locked} items={[
        { to: "/app", label: "Overview", icon: LayoutDashboard, end: true },
        { to: "/app/events", label: "Live events", icon: Activity },
        { to: "/app/sessions", label: "Sessions", icon: Users },
        { to: "/app/approvals", label: "Approvals", icon: ListChecks, badge: pending },
      ]} />
      <Group title="Configure" close={close} locked={locked} items={[
        { to: "/app/policy", label: "Policy", icon: FileCode2 },
        { to: "/app/capabilities", label: "Capabilities", icon: KeyRound },
        { to: "/app/integrations", label: "Integrations", icon: Plug },
      ]} />
      <Group title="Explore" close={close} items={[
        { to: "/app/simulator", label: "Attack simulator", icon: Swords },
        { to: "/app/playground", label: "Policy playground", icon: FlaskConical },
        { to: "/app/connect", label: "Connect an agent", icon: BookOpen },
      ]} />
      <div className="mt-auto space-y-2">
        <div className="rounded-xl border border-line bg-white/[0.02] px-3 py-2.5 font-mono text-[10.5px]">
          <div className="flex items-center gap-1.5">
            <span className={cx("h-1.5 w-1.5 rounded-full", health ? "animate-pulsering bg-emerald-400" : "bg-red-500")} />
            <span className="text-zinc-300">{health ? "Gateway online" : healthError ? "Gateway offline" : "Connecting…"}</span>
            {health && (
              <span className={cx("ml-auto rounded px-1.5 py-px text-[9.5px] font-semibold", health.mode === "block" ? "bg-brand-500/15 text-brand-300" : "bg-fuchsia-500/15 text-fuchsia-300")}>
                {health.mode.toUpperCase()}
              </span>
            )}
          </div>
          <div className="mt-1 truncate text-zinc-600" title={SERVER_URL}>{SERVER_URL.replace(/^https?:\/\//, "")}</div>
        </div>
        <div className="flex gap-2">
          <a href={REPO_URL} target="_blank" rel="noreferrer" className="btn-ghost flex-1 px-2 text-[12px]"><BrandIcon name="github" size={13} /> Source</a>
          {admin && health?.auth.admin && (
            <button onClick={logout} className="btn-ghost px-2.5" title="Sign out"><LogOut size={13} /></button>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-ink-950">
      <aside className="sticky top-0 hidden h-screen w-[248px] shrink-0 border-r border-line bg-[#0B0B0D] lg:block">{sidebar}</aside>
      <AnimatePresence>
        {open && (
          <motion.div className="fixed inset-0 z-50 lg:hidden" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
            <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={close} />
            <motion.aside initial={{ x: -280 }} animate={{ x: 0 }} exit={{ x: -280 }} transition={{ type: "spring", damping: 30, stiffness: 300 }}
              className="absolute inset-y-0 left-0 w-[268px] border-r border-line bg-[#0B0B0D]">{sidebar}</motion.aside>
          </motion.div>
        )}
      </AnimatePresence>
      <div className="min-w-0 flex-1">
        <div className="sticky top-0 z-40 flex h-14 items-center gap-3 border-b border-line bg-ink-950/80 px-4 backdrop-blur-xl sm:px-6">
          <button onClick={() => setOpen(!open)} className="text-zinc-300 lg:hidden" aria-label="menu">{open ? <X size={18} /> : <Menu size={18} />}</button>
          <LogoMark size={22} className="lg:hidden" />
          <div className="ml-auto flex items-center gap-2">
            {admin && (
              <Link to="/app/approvals" className="relative grid h-8 w-8 place-items-center rounded-lg text-zinc-400 hover:bg-white/5 hover:text-zinc-100" title="Approvals">
                <Bell size={15} />
                {pending > 0 && <span className="absolute right-1.5 top-1.5 h-2 w-2 animate-pulsering rounded-full bg-brand-500" />}
              </Link>
            )}
            <Link to="/app/runs" className="btn-primary px-3 py-1.5 text-[12.5px]"><Bot size={14} /> New agent run</Link>
          </div>
        </div>
        <main className="mx-auto w-full max-w-[1320px] px-4 py-7 sm:px-6 lg:px-8">
          <motion.div key={loc.pathname} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }}>
            <Outlet />
          </motion.div>
        </main>
      </div>
    </div>
  );
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { admin, checking, login, health } = useAuth();
  const [tok, setTok] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (checking) return null;
  if (admin) return <>{children}</>;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    const ok = await login(tok);
    setBusy(false);
    if (!ok) setErr("That token was rejected by the gateway.");
  };
  return (
    <div className="relative mx-auto mt-10 max-w-md">
      <div className="pointer-events-none absolute -top-24 left-1/2 h-56 w-[480px] -translate-x-1/2 rounded-full bg-brand-500/15 blur-3xl" />
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="card relative p-7">
        <LogoMark size={40} />
        <h2 className="mt-5 text-[20px] font-semibold tracking-tight text-white">Sign in to the control plane</h2>
        <p className="mt-1 text-[13px] text-zinc-500">Enter the gateway's admin token (<code className="text-zinc-400">FG_ADMIN_TOKEN</code>).</p>
        <form onSubmit={submit} className="mt-5 space-y-3">
          <input type="password" value={tok} onChange={(e) => setTok(e.target.value)} placeholder="fg_admin_…" className="input" autoFocus />
          {err && <p className="text-[12.5px] text-red-300">{err}</p>}
          <button disabled={busy || !tok} className="btn-primary w-full py-2.5">Continue</button>
        </form>
        <div className="hairline my-5" />
        <p className="text-[12.5px] leading-relaxed text-zinc-500">
          Just exploring? The <Link to="/app/simulator" className="text-brand-400 hover:underline">attack simulator</Link> and{" "}
          <Link to="/app/playground" className="text-brand-400 hover:underline">policy playground</Link> run the real engine without signing in.
          {health && !health.auth.admin && " (This gateway has no admin token configured.)"}
        </p>
      </motion.div>
    </div>
  );
}
