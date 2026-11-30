# Supabase Scanner — SaaS Architecture & Plan

Status: proposed, approved to build. One shared detection engine, usable from CLI, Web, and MCP.

## 1. Goal

A micro-SaaS that scans a Supabase project for security problems (exposed keys, missing RLS,
PII exposure, public buckets, weak auth config). The same detection logic ("the brain") must run
from three surfaces without being rewritten:

1. **CLI** — local power users, CI, cron.
2. **Web** — a user pastes their Supabase URL + key and gets a report, in the browser.
3. **MCP** — a tool that AI agents can call.

## 2. Non-negotiable principles

1. **The key never reaches our server.** Web scan runs 100% client-side (browser calls Supabase
   directly). This is both the legal shield and the main selling point.
2. **Graceful degradation, not hard assumptions.** The core takes an injected `fetch`. Each check
   reports a finding; if an endpoint is blocked (CORS) or unreachable, that is a finding
   ("could not reach from this environment"), not a crash. This makes the web-vs-CLI capability
   difference a runtime fact, not an architecture decision we must resolve before building.
3. **The promise is checkable.** Scan page ships a strict CSP (`connect-src` limited to Supabase
   hosts), no third-party scripts/analytics on that page, key never placed in the URL or storage,
   core is open source.
4. **Self-audit framing.** The product is for scanning your own project. ToS + ownership
   attestation before a scan. No bulk/discovery features. One target per run.
5. **Never log or echo secret material.** No key in argv for the CLI (use env/stdin). Never print
   more than a minimal masked preview.

## 3. Repository layout (TS monorepo, pnpm workspaces)

```
supabase-scanner/
├─ packages/core/     Detection engine. Pure TS, no Node APIs, fetch injected.
│                     Rules live in data files. Returns Finding[] with stable rule IDs.
│                     Runs identically in Node and the browser.
├─ packages/cli/      Node CLI. Key from env/stdin (never argv). --json output.
├─ packages/mcp/      MCP server, local stdio only. Key from server env config, not a tool arg.
│                     Returns findings WITHOUT raw cell values (no scanned data into agent context).
├─ apps/web/          Vite + React, single scan page, static hosting, strict CSP. Publishable/anon key.
└─ docs/
```

The legacy Python `scan.py` was retired once its checks were ported or dropped
(see sections 4, 5, and step 8).

## 4. What we reuse vs rebuild

- **Reuse (the IP):** sensitive column/value patterns, key classification, the endpoint list, the
  masking logic. Ported from the legacy Python scanner into `packages/core` as data + pure functions.
- **Rebuild (the shell):** everything that mixed `print_*` with logic. In the legacy scanner every
  method printed as it went and findings were bare tuples. The port split this into "engine returns
  structured findings" + "renderers (CLI text, JSON, web UI) consume them".

## 5. Detection-quality fixes to carry into core (backlog)

These were real weaknesses in the legacy scanner found during review. All are resolved in core:

- [x] anon key alone must NOT be auto-HIGH (anon is public by design). Fixed: an anon/publishable
      key is INFO on its own.
- [x] "N tables accessible" from the OpenAPI listing means *listed*, not *readable*. Fixed:
      "enumerable" (LOW) is separate from a table the key can actually query (RLS check).
- [x] ">1000 rows = missing RLS" is a weak signal. Fixed: the signal is a public key able to read
      rows at all; exact counts come from `Content-Range`.
- [x] Credit-card regex needs a Luhn check to cut false positives. Fixed.
- [x] `/functions/v1/` does NOT list edge functions (needs Management API), and realtime is a
      WebSocket, so the "channels" REST probe is a false signal. DROPPED both rather than ship a
      misleading check.
- [x] Row count comes from the `Content-Range` response header, not a second `select=count` query.

## 6. Security model per surface

| Surface | Key it accepts | Where key lives | Full-access (service_role / sb_secret_) |
|---|---|---|---|
| Web | publishable / anon | browser memory only | NOT accepted on web; direct to CLI |
| CLI | any | env or stdin, user's machine | allowed, local only |
| MCP | any | server env config, local stdio | allowed, local only |

## 7. Scheduled / recurring scans (deferred)

Build later, in this order. Never store a full-access key.

1. **User-run schedule:** user puts the CLI in their own cron/CI, key in their secrets. Optionally
   uploads a findings-only report (no key, no samples) to a dashboard. This is the paid feature that
   fits the model.
2. **Hosted monitoring, publishable key only**, after ownership is verified.
3. For deeper hosted checks later: Supabase OAuth integration with scoped, revocable tokens. Never a
   stored full-access key.

## 8. Abuse mitigations (what is worth building)

- Self-audit positioning + ToS + ownership attestation before scanning.
- Report column names, counts, masked values only. No raw-row export.
- Single target per run. No bulk or discovery.
- Ownership verification (Supabase OAuth) required for anything hosted or recurring.
- Do NOT bother with client-side rate limits or "ownership checks" enforced in open client code —
  unenforceable, not worth the effort.

## 9. Build order (checklist)

- [x] **0. Commit** pending `scan.py` fixes + `.gitignore` + this doc.
- [x] **1. Spike:** static page hitting a project we own with each key type, record what the
      browser can and cannot read (REST count header, storage list, auth settings). Decides web scope.
      DONE on 2026-11-29, from the browser (Claude in Chrome) against two owned projects with their
      anon / `sb_publishable_` keys. No CORS block on REST (probe + hints), `/auth/v1/settings`, the
      storage bucket list, or the admin endpoints, so the web scan runs fully client-side. With a real
      public key every table reported "no access" (RLS held), so the anon-key scan is a true RLS pass,
      unlike a service_role scan that bypasses RLS and reads every table as visible. Earlier findings
      from Node (hosted project, legacy anon key):
      - `GET /rest/v1/` (OpenAPI) is 401 "Only the service_role API key can be used for this
        endpoint". A public key cannot list tables, so the probe by name is the normal path.
      - A table with no grant answers 401 + code `42501`; a missing one 404 + `PGRST205`, whose
        hint names the closest real table. Following hints found 10 of 13 tables with no names
        given.
      - Not visible to a public key: RPC grants, `verify_jwt` on functions, storage policies.
- [x] **2. Monorepo scaffold:** root `package.json` + `pnpm-workspace.yaml` + `tsconfig.base.json`.
- [x] **3. `packages/core` foundation:** types + `Finding` model, key classification, column + value
      rules as data, ported tests.
- [x] **4. `packages/core` checks:** table enumeration + RLS/row-count checks (mock-fetch tests).
- [x] **5. `packages/cli`:** JSON output, key from env/stdin.
- [x] **6. `apps/web`:** single page, publishable key, CSP in place.
- [x] **7. `packages/mcp`:** local stdio, findings without raw values.
- [x] **8. Remaining checks:** storage and auth ported into core with role-aware severity; the
      functions and realtime REST probes were dropped as false signals (see section 5). The legacy
      `scan.py` has been retired. A target-unreachable finding now collapses the per-check "could not
      reach" noise (common when a project is paused) into one line.
- [ ] **9. npm release:** CLI as `supabase-scan`, MCP as `supabase-scan-mcp`,
      core bundled into both (not published).
  - [x] Rename, bundle core, npm metadata and READMEs, `publish-npm.yml` (trusted publishing).
  - [x] 0.4.0 published by hand on 2026-11-30 (`supabase-scan`, `supabase-scan-mcp`), tag `v0.4.0`.
        The account uses passkey 2FA (no OTP code): `npm publish` needs a TTY to print the
        browser auth link, so run it in a real terminal (or under `script -q /dev/null`).
  - [ ] On npmjs.com, add this repo + `publish-npm.yml` as trusted publisher on both packages
        (package Settings > Trusted publishing). Later releases: bump, then push a `v<version>` tag.
  - [ ] Optional, waiting on the owner: an npm version badge in the README, and repo topics
        `rls`, `row-level-security`, `mcp-server`.

**Thinnest proving slice:** steps 3–6 with only key analysis + one table check, running in both CLI
and browser from the same core. If that works, the whole shape is proven.
