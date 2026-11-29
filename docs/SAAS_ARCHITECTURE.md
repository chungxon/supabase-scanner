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
├─ scan.py            Legacy Python CLI. Kept as reference until TS CLI passes parity fixtures, then retired.
└─ docs/
```

## 4. What we reuse vs rebuild

- **Reuse (the IP):** sensitive column/value patterns, key classification, the endpoint list, the
  masking logic. Ported from `scan.py` into `packages/core` as data + pure functions.
- **Rebuild (the shell):** everything that mixes `print_*` with logic. In `scan.py` every method
  prints as it goes and findings are bare tuples. The port splits this into "engine returns
  structured findings" + "renderers (CLI text, JSON, web UI) consume them".

## 5. Detection-quality fixes to carry into core (backlog)

These are real weaknesses in `scan.py` found during review. Fix them during the port, do not copy
them forward verbatim:

- [ ] anon key alone must NOT be auto-HIGH (anon is public by design) — every scan currently reports
      at least HIGH, which makes severity meaningless.
- [ ] "N tables accessible" from the OpenAPI listing means *listed*, not *readable*. Separate
      "enumerable" from "readable".
- [ ] ">1000 rows = missing RLS" is a weak signal. Prefer: anon/publishable key able to read rows at
      all from a table that should be protected.
- [ ] Credit-card regex needs a Luhn check to cut false positives.
- [ ] `/functions/v1/` does NOT list edge functions (needs Management API). Either do a real check or
      drop it. Same scrutiny for the realtime "channels" endpoint (realtime is a WebSocket).
- [ ] Row count must come from the `Content-Range` response header, not a second `select=count` query
      (already fixed in scan.py; keep in core).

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
- [ ] **1. Spike (~1h):** static page hitting a project we own with each key type, record what the
      browser can and cannot read (REST count header, storage list, auth settings). Decides web scope.
      NEEDS: one throwaway/owned Supabase project URL + keys. STILL PENDING (needs a project).
      Partly answered from Node on 2026-11-29 (hosted project, legacy anon key; browser CORS not
      tested yet):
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
- [x] **5. `packages/cli`:** JSON output, key from env/stdin. Parity fixtures against `scan.py` TODO.
- [x] **6. `apps/web`:** single page, publishable key, CSP in place.
- [x] **7. `packages/mcp`:** local stdio, findings without raw values.
- [ ] **8. Remaining checks** (storage, auth, functions, realtime) in core, then retire `scan.py`.

**Thinnest proving slice:** steps 3–6 with only key analysis + one table check, running in both CLI
and browser from the same core. If that works, the whole shape is proven.
