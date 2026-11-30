# First real run: open items

Found on 2026-11-29 by scanning a hosted project we own with its legacy anon
key (CLI and MCP). Fixed already: table discovery without the OpenAPI spec
(182b402), the anon expiry HIGH (2bef71f), the MCP target bound to
`SUPABASE_SCAN_URL` and no redirects (f4ac2eb), docs (839bfd1).

## Still open

- [x] **Column and value rules are unused.** Done 2026-11-29: column names
      come from the OpenAPI spec when it is open, and sensitive ones on a
      publicly readable table are flagged (`columns.sensitive_readable`). No
      row is read for it, so a hidden spec means no column check.
      `includeSamples` was in use after all (masked auth and storage samples).
      `rules/values.ts` stays exported but unused: it would need row values.
- [x] **The RLS count request returns one real row.** Done 2026-11-30:
      `rls.ts` now sends `select=*&limit=0` with `count=exact`, the request the
      table probe already used. Checked against two owned hosted projects with
      their public keys: a readable 10-row table answered 206, a count of 10 in
      `Content-Range` and `[]` (the old request returned 130 bytes, one row).
      Denied tables answered 401 to the old `Range: 0-0` GET, to `HEAD` and to
      `limit=0`. `HEAD` also worked from Node (200, count in `Content-Range`),
      but was not tried from a browser, so `limit=0` was picked. Before, the
      request was `select=*` with `Range: 0-0`, whose body carried row 0.
- [x] **CLI can hang on stdin.** Fixed 2026-11-29: stdin is read until the
      first newline, the end, or 5s (`packages/cli/src/stdin.ts`). With no `SUPABASE_SCAN_KEY` and stdin an
      open pipe that never closes (some CI runners, `cmd | supabase-scan`
      with a slow producer), `readStdin` waits forever. Add a timeout or read
      stdin only when it is not a TTY and has data.
- [x] **A refused redirect reads like a network error.** Fixed 2026-11-29:
      Node's "unexpected redirect" cause is named, and the unreachable finding
      always says to use the final `https://` URL (browsers give no cause). With
      `redirect: "error"` a 301 (an `http://` URL, a custom domain) shows as
      "fetch failed" / "Failed to fetch". Say that a redirect was refused and
      to use the final `https://` URL.
- [ ] **Web: `frame-ancestors` in a meta CSP is ignored** by browsers. Send it
      as a header from the host (or `X-Frame-Options: DENY`) if clickjacking
      matters for the scan page. GitHub Pages cannot set custom headers, so
      this needs a host that can (Cloudflare Pages `_headers`, Netlify,
      Vercel) or a proxy in front. Low risk today: the page holds no session
      and a framed page cannot read what the user types. (2026-11-29: the
      meta CSP now sits right after the charset, before any script tag.)
- [x] **Spike, browser side.** Done 2026-11-29 from the web page against two
      owned projects: no CORS block on REST, auth settings, storage list, or
      admin endpoints. Results in `SAAS_ARCHITECTURE.md` step 1.
- [x] **Limits of a public-key scan, to show in the report.** Done
      2026-11-29: `SCAN_LIMITS` in core, shown by web, CLI, MCP and the AI
      prompt (hidden when the target was unreachable). It cannot see
      RPC (function) grants, `verify_jwt` on edge functions, or storage
      policies. A clean scan should say so, not read as "secure".

## Not a bug

- `tables.name_hint` (LOW) on every hosted project: PostgREST's hint is
  how the probe finds real names. Names alone are not a leak while grants
  and RLS hold.
- With the OpenAPI spec hidden, each readable table gets two requests to the
  same URL: the probe in `enumerateTables.ts`, then the count in `rls.ts`
  (only that one sends `count=exact`). One extra cheap request per table, left
  as is on 2026-11-30: merging them would tie the probe to the RLS check.
