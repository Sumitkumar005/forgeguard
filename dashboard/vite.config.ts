import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: /api is proxied to a local ForgeGuard server. Prod (Vercel): set VITE_API_URL.
export default defineConfig({
  plugins: [react()],
  server: { port: 5174, proxy: { "/api": { target: process.env.FG_API ?? "http://127.0.0.1:8787", changeOrigin: true } } },
  preview: { port: 4174, proxy: { "/api": { target: process.env.FG_API ?? "http://127.0.0.1:8787", changeOrigin: true } } },
});
