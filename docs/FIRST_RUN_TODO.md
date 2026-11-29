# First real run: open items

Found on 2026-11-29 by scanning a hosted project we own with its legacy anon
key (CLI and MCP). Fixed already: table discovery without the OpenAPI spec
(182b402), the anon expiry HIGH (2bef71f), the MCP target bound to
`SUPABASE_SCAN_URL` and no redirects (f4ac2eb), docs (839bfd1).

## Still open

- [ ] **Column and value rules are unused.** `rules/columns.ts` and
      `rules/values.ts` are tested but no check calls them, and
      `ScanInput.includeSamples` is read by nothing. A readable table is
      reported by row count only. Decide: wire them into the RLS check (one
      `limit=1` read per readable table) or drop the option.
- [ ] **CLI can hang on stdin.** With no `SUPABASE_SCAN_KEY` and stdin an
      open pipe that never closes (some CI runners, `cmd | supabase-scan`
      with a slow producer), `readStdin` waits forever. Add a timeout or read
      stdin only when it is not a TTY and has data.
- [ ] **A refused redirect reads like a network error.** With
      `redirect: "error"` a 301 (an `http://` URL, a custom domain) shows as
      "fetch failed" / "Failed to fetch". Say that a redirect was refused and
      to use the final `https://` URL.
- [ ] **Web: `frame-ancestors` in a meta CSP is ignored** by browsers. Send it
      as a header from the host (or `X-Frame-Options: DENY`) if clickjacking
      matters for the scan page.
- [ ] **Spike, browser side.** Node results are in `SAAS_ARCHITECTURE.md`
      step 1. Still to check from the web page: CORS on the probe requests
      and on storage and auth endpoints.
- [ ] **Limits of a public-key scan, to show in the report.** It cannot see
      RPC (function) grants, `verify_jwt` on edge functions, or storage
      policies. A clean scan should say so, not read as "secure".

## Not a bug

- `tables.name_hint` (LOW) on every hosted project: PostgREST's hint is
  how the probe finds real names. Names alone are not a leak while grants
  and RLS hold.
