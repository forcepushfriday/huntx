import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Dev: vite on 5173, proxying the API and MCP to the running huntx serve.
// Build: straight into src/huntx/web/, so the wheel ships the UI and
// `pip install huntx` needs no Node.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8733",
      "/mcp": "http://127.0.0.1:8733",
    },
  },
  build: { outDir: "../src/huntx/web", emptyOutDir: true },
});
