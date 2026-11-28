import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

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
  plugins: [react(), cspOnBuild()],
  build: {
    target: "es2022",
  },
});
