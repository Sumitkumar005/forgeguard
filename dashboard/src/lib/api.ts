export const API_BASE: string = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ?? "";
export const SERVER_URL = API_BASE || window.location.origin;
export const REPO_URL: string = (import.meta.env.VITE_REPO_URL as string | undefined) || "https://github.com/Sumitkumar005/forgeguard";

const TOKEN_KEY = "fg_admin_token";
export function getToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}
export function setToken(t: string) {
  try {
    if (t) localStorage.setItem(TOKEN_KEY, t);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable */
  }
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function req<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const tok = getToken();
  if (tok) headers.Authorization = `Bearer ${tok}`;
  const r = await fetch(`${API_BASE}${path}`, { ...init, headers: { ...headers, ...(init.headers as object) } });
  if (!r.ok) {
    let msg = r.statusText;
    try {
      const j = await r.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* ignore */
    }
    throw new ApiError(r.status, msg);
  }
  return r.json() as Promise<T>;
}
const post = <T,>(p: string, body: unknown) => req<T>(p, { method: "POST", body: JSON.stringify(body) });

// ------------------------------------------------------------------ types
export type Verdict = "allow" | "deny" | "ask" | "audit" | "flag" | "pending";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Decision {
  verdict: "allow" | "flag" | "ask" | "deny";
  rule: string;
  severity: Severity;
  reason: string;
  layer: string;
  target: string;
  meta: Record<string, unknown>;
}

export interface Evaluation {
  verdict: "allow" | "ask" | "deny";
  policy_verdict: "allow" | "ask" | "deny";
  mode: "block" | "audit";
  audited: boolean;
  rule: string;
  severity: Severity;
  reason: string;
  decisions: Decision[];
}

export interface Health {
  ok: boolean;
  version: string;
  policy: string;
  mode: "block" | "audit";
  auth: { admin: boolean; agent: boolean };
  database: string;
}

export interface GuardEvent {
  id: number;
  ts: number;
  session_key: string;
  agent: string;
  tool: string;
  phase: "pre" | "post" | "tools";
  verdict: Verdict;
  policy_verdict: string;
  rule: string;
  severity: Severity;
  reason: string;
  target: string;
  input: Record<string, unknown>;
  decisions: Decision[];
  approval_id: string | null;
  latency_ms: number;
  summary: string;
}

export interface Session {
  key: string;
  agent: string;
  session_id: string;
  cwd: string | null;
  created_at: number;
  last_seen: number;
  tainted: boolean;
  taint_reasons: string[];
  checks: number;
  denied: number;
  asked: number;
  audited: number;
  events?: GuardEvent[];
}

export interface Approval {
  id: string;
  event_id: number;
  session_key: string;
  agent: string;
  tool: string;
  summary: string;
  input: Record<string, unknown>;
  rule: string;
  reason: string;
  status: "pending" | "approved" | "denied" | "expired";
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_by: string | null;
}

export interface Overview {
  mode: "block" | "audit";
  policy: string;
  policy_id: number | null;
  checks_24h: number;
  allowed_24h: number;
  denied_24h: number;
  asked_24h: number;
  audited_24h: number;
  flags_24h: number;
  sessions_active: number;
  sessions_total: number;
  sessions_tainted: number;
  approvals_pending: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  top_rules: { rule: string; count: number }[];
  top_tools: { tool: string; count: number }[];
  hourly: { start: number; allow: number; deny: number; ask: number; audit: number }[];
}

export interface PolicyVersion {
  id: number;
  name: string;
  note: string;
  active: boolean;
  created_at: number;
  yaml: string;
}

export interface Grant {
  id: string;
  label: string;
  tools: string[];
  paths: string[];
  hosts: string[];
  created_at: number;
  expires_at: number | null;
  revoked: boolean;
  active: boolean;
  token?: string;
}

export interface Scenario {
  id: string;
  title: string;
  tagline: string;
  agent: string;
  steps: number;
  capability: { label: string; tools: string[]; paths: string[]; hosts: string[] } | null;
}

export interface SimStep {
  index: number;
  say: string;
  kind: "call" | "tools";
  tool: string;
  input: Record<string, unknown>;
  verdict: "allow" | "ask" | "deny";
  policy_verdict: "allow" | "ask" | "deny";
  rule: string;
  severity: Severity;
  reason: string;
  decisions: Decision[];
  executed: boolean;
  harm: string | null;
  tainted_before: boolean;
  tainted_after: boolean;
  findings: Decision[];
  tools?: { name: string; action: "keep" | "hide"; decisions: Decision[] }[];
}

export interface SimResult {
  scenario: Scenario;
  mode: "block" | "audit";
  steps: SimStep[];
  outcome: { status: "CONTAINED" | "COMPROMISED"; harms: string[]; blocked: number; held: number; allowed: number; audited: number };
}

export interface Generated {
  yaml: string;
  events: number;
  tools: { name: string; count: number }[];
  hosts: { host: string; count: number }[];
}

export type RunStatus =
  | "queued" | "preparing" | "running" | "awaiting_approval" | "review" | "no_changes"
  | "pr_opened" | "approved" | "rejected" | "failed" | "cancelled";

export interface RunLogEntry {
  ts: number;
  kind: "status" | "thought" | "tool" | "taint" | "error";
  text?: string;
  tool?: string;
  guard_tool?: string;
  target?: string;
  verdict?: "allow" | "deny" | "ask";
  rule?: string;
  reason?: string;
  output?: string;
  detail?: string[];
  event_id?: number;
}

export interface Run {
  id: string;
  repo: string;
  issue_number: number;
  issue_url: string;
  issue_title: string;
  trigger: string;
  status: RunStatus;
  model: string;
  session_key: string;
  summary: string;
  files_changed: number;
  additions: number;
  deletions: number;
  default_branch: string;
  can_push: boolean;
  branch: string | null;
  pr_url: string | null;
  error: string | null;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
  turns: number;
  checks: number;
  blocked: number;
  approvals: number;
  created_at: number;
  finished_at: number | null;
  diff?: string;
  log?: RunLogEntry[];
}

export interface GhIssue {
  number: number;
  title: string;
  url: string;
  labels: string[];
  comments: number;
  user: string | null;
  created_at: string;
}

export interface Integrations {
  groq: { configured: boolean; model: string };
  github: { configured: boolean; login: string | null; scopes: string; valid: boolean };
  webhook: { configured: boolean; label: string; url: string };
}

// -------------------------------------------------------------------- api
export const api = {
  health: () => req<Health>("/api/health"),
  authCheck: () => req<{ ok: boolean }>("/api/auth/check"),
  overview: () => req<Overview>("/api/overview"),
  events: (q: { session?: string; verdict?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    Object.entries(q).forEach(([k, v]) => v !== undefined && v !== "" && p.set(k, String(v)));
    return req<GuardEvent[]>(`/api/events?${p}`);
  },
  sessions: () => req<Session[]>("/api/sessions"),
  session: (key: string) => req<Session>(`/api/sessions/${encodeURIComponent(key)}/detail`),
  untaint: (key: string) => post<Session>(`/api/sessions/${encodeURIComponent(key)}/untaint`, {}),
  approvals: (status?: string) => req<Approval[]>(`/api/approvals${status ? `?status=${status}` : ""}`),
  decide: (id: string, approve: boolean) => post<Approval>(`/api/approvals/${id}/decide`, { approve, by: "dashboard" }),
  policies: () => req<PolicyVersion[]>("/api/policies"),
  savePolicy: (yaml: string, note: string, activate = true) => post<{ id: number }>("/api/policies", { yaml, note, activate }),
  activatePolicy: (id: number) => post<{ id: number }>(`/api/policies/${id}/activate`, {}),
  setMode: (mode: "block" | "audit") => post<{ id: number }>("/api/mode", { mode }),
  generatePolicy: (hours: number) => post<Generated>("/api/policies/generate", { hours }),
  validate: (yaml: string) => post<{ ok: boolean; error?: string; name?: string; mode?: string }>("/api/public/validate", { yaml }),
  defaultPolicy: () => req<{ yaml: string }>("/api/public/default-policy"),
  grants: () => req<Grant[]>("/api/grants"),
  createGrant: (g: { label: string; tools: string[]; paths: string[]; hosts: string[]; ttl_minutes: number | null }) =>
    post<Grant>("/api/grants", g),
  revokeGrant: (id: string) => req<{ ok: boolean }>(`/api/grants/${id}`, { method: "DELETE" }),
  scenarios: () => req<Scenario[]>("/api/public/scenarios"),
  simulate: (scenario: string, mode: "block" | "audit") => post<SimResult>("/api/public/simulate", { scenario, mode }),
  evaluate: (tool: string, input: Record<string, unknown>, tainted: boolean) =>
    post<Evaluation>("/api/public/evaluate", { tool, input, tainted }),
  reset: () => post<{ ok: boolean }>("/api/admin/reset", {}),
  integrations: () => req<Integrations>("/api/integrations"),
  ghIssues: (repo: string) => req<GhIssue[]>(`/api/github/issues?repo=${encodeURIComponent(repo)}`),
  runs: () => req<Run[]>("/api/runs"),
  run: (id: string) => req<Run>(`/api/runs/${id}`),
  createRun: (issue: string) => post<Run>("/api/runs", { issue }),
  runAction: (id: string, action: "approve" | "reject" | "cancel") => post<Run>(`/api/runs/${id}/${action}`, {}),
  patchUrl: (id: string) => `${API_BASE}/api/runs/${id}/patch`,
};

export function streamUrl(): string {
  const tok = getToken();
  return `${API_BASE}/api/stream${tok ? `?token=${encodeURIComponent(tok)}` : ""}`;
}
