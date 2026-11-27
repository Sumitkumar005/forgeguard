import React from "react";
import { MotionGlobalConfig } from "framer-motion";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Layout, RequireAdmin } from "./components/Layout";
import "./index.css";
import { AuthProvider } from "./lib/auth";
import { Approvals } from "./pages/Approvals";
import { Capabilities } from "./pages/Capabilities";
import { Connect } from "./pages/Connect";
import { Events } from "./pages/Events";
import { Integrations } from "./pages/Integrations";
import { Landing } from "./pages/Landing";
import { Overview } from "./pages/Overview";
import { Playground } from "./pages/Playground";
import { PolicyPage } from "./pages/Policy";
import { RunDetail } from "./pages/RunDetail";
import { Runs } from "./pages/Runs";
import { SessionDetail, Sessions } from "./pages/Sessions";
import { Simulator } from "./pages/Simulator";

// ?static renders every animation in its final state (used for docs screenshots)
if (new URLSearchParams(window.location.search).has("static")) MotionGlobalConfig.skipAnimations = true;

const admin = (el: React.ReactNode) => <RequireAdmin>{el}</RequireAdmin>;

function Home() {
  // keep old shareable links (/?run=...) working
  const loc = useLocation();
  if (new URLSearchParams(loc.search).has("run")) return <Navigate to={`/app/simulator${loc.search}`} replace />;
  return <Landing />;
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/app" element={<Layout />}>
            <Route index element={admin(<Overview />)} />
            <Route path="runs" element={admin(<Runs />)} />
            <Route path="runs/:id" element={admin(<RunDetail />)} />
            <Route path="events" element={admin(<Events />)} />
            <Route path="sessions" element={admin(<Sessions />)} />
            <Route path="sessions/:key" element={admin(<SessionDetail />)} />
            <Route path="approvals" element={admin(<Approvals />)} />
            <Route path="policy" element={admin(<PolicyPage />)} />
            <Route path="capabilities" element={admin(<Capabilities />)} />
            <Route path="integrations" element={admin(<Integrations />)} />
            <Route path="simulator" element={<Simulator />} />
            <Route path="playground" element={<Playground />} />
            <Route path="connect" element={<Connect />} />
            <Route path="*" element={<Navigate to="/app" replace />} />
          </Route>
          {["simulator", "playground", "connect", "overview", "events", "sessions", "approvals", "policy", "capabilities"].map((p) => (
            <Route key={p} path={`/${p}`} element={<Navigate to={`/app/${p === "overview" ? "" : p}`} replace />} />
          ))}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  </React.StrictMode>,
);
