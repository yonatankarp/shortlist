import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Run with web/ as the root (`vite web`, `vitest --root web`). In development the API runs on its own port and
// this server forwards /api there, so the browser talks to one origin. Every other path, /scans/<id> included, gets the page.
export default defineConfig({
  plugins: [react()],
  // changeOrigin: the API answers only requests whose Host is its own 127.0.0.1:3000.
  server: { proxy: { "/api": { target: "http://127.0.0.1:3000", changeOrigin: true } } },
  // css: the page tests read styles.css as text to check its reduced-motion rules.
  test: { environment: "happy-dom", include: ["src/**/*.test.tsx"], css: { include: /styles\.css/ } },
});
