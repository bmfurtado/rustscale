import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The server serves the console under /admin, from files embedded in its
// binary. `npm run dev` proxies the API to a server running locally.
export default defineConfig({
  base: "/admin/",
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // The server's content security policy allows no inline scripts.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
  server: {
    proxy: {
      "^/admin/(api|login|logout)": "http://127.0.0.1:8080",
      "/api": "http://127.0.0.1:8080",
    },
  },
});
