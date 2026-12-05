import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// /api and /health are proxied to the FastAPI backend (default http://127.0.0.1:8000) so the browser stays same-origin.
const target = process.env.IMPACTGRAPH_API ?? "http://127.0.0.1:8000";
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": target, "/health": target } },
  preview: { port: 4173, proxy: { "/api": target, "/health": target } },
});
