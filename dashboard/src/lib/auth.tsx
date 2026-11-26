import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api, getToken, setToken, streamUrl, type Health } from "./api";

interface AuthState {
  health: Health | null;
  healthError: string | null;
  admin: boolean; // can read admin endpoints
  checking: boolean;
  login: (token: string) => Promise<boolean>;
  logout: () => void;
  refreshHealth: () => void;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [admin, setAdmin] = useState(false);
  const [checking, setChecking] = useState(true);

  const refreshHealth = useCallback(() => {
    api.health().then(
      (h) => {
        setHealth(h);
        setHealthError(null);
      },
      (e) => setHealthError((e as Error).message || "server unreachable"),
    );
  }, []);

  const verify = useCallback(async () => {
    try {
      await api.authCheck();
      setAdmin(true);
      return true;
    } catch {
      setAdmin(false);
      return false;
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    refreshHealth();
    void verify();
    const t = setInterval(refreshHealth, 30000);
    return () => clearInterval(t);
  }, [refreshHealth, verify]);

  const login = async (token: string) => {
    setToken(token.trim());
    const ok = await verify();
    if (!ok) setToken("");
    return ok;
  };
  const logout = () => {
    setToken("");
    void verify();
  };

  return (
    <Ctx.Provider value={{ health, healthError, admin, checking, login, logout, refreshHealth }}>{children}</Ctx.Provider>
  );
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside provider");
  return v;
}

export interface StreamMsg {
  type: "event" | "approval" | "policy" | "session" | "run" | "run_log";
  [k: string]: unknown;
}

/** Subscribe to the live server stream (admin only). */
export function useStream(onMsg: (m: StreamMsg) => void, enabled: boolean): boolean {
  const cb = useRef(onMsg);
  cb.current = onMsg;
  const [live, setLive] = useState(false);
  useEffect(() => {
    if (!enabled || new URLSearchParams(window.location.search).has("nostream")) return;
    const es = new EventSource(streamUrl());
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (e) => {
      try {
        cb.current(JSON.parse(e.data));
      } catch {
        /* ignore */
      }
    };
    return () => {
      es.close();
      setLive(false);
    };
  }, [enabled, getToken()]); // eslint-disable-line react-hooks/exhaustive-deps
  return live;
}
