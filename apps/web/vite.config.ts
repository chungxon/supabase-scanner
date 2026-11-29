import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

const root = dirname(fileURLToPath(import.meta.url));

/**
 * The scan runs entirely in the browser. A strict CSP makes the promise
 * checkable: the page can only connect to Supabase hosts, loads no third-party
 * scripts, and runs no analytics. Injected at build time only so dev HMR works.
 */
const CSP = [
  "default-src 'self'",
  "connect-src https://*.supabase.co",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

function cspOnBuild(): Plugin {
  return {
    name: "csp-on-build",
    apply: "build",
    transformIndexHtml(html) {
      return html.replace(
        "</head>",
        `  <meta http-equiv="Content-Security-Policy" content="${CSP}">\n</head>`,
      );
    },
  };
}

export default defineConfig({
  // Relative base so assets resolve under any GitHub Pages project path.
  base: "./",
  plugins: [react(), cspOnBuild()],
  build: {
    target: "es2022",
    rollupOptions: {
      input: {
        // Landing page and the scanner app are separate HTML entries (MPA),
        // so no client-side router or 404 fallback is needed on static hosting.
        main: resolve(root, "index.html"),
        app: resolve(root, "app.html"),
        privacy: resolve(root, "privacy.html"),
      },
    },
  },
});
