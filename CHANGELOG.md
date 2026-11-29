# Changelog

## 0.1.0 — 2026-11-29

First release. One detection engine, three surfaces.

### Added

- **Core engine** (`packages/core`): key classification, table enumeration by
  name with PostgREST hint-following, RLS / row-exposure checks via
  `Content-Range`, storage bucket and object checks, and auth config / admin
  endpoint checks. Every check is role-aware: access a `service_role` key has by
  design is INFO, the same access by a public key is the finding.
- **CLI** (`packages/cli`): key from `SUPABASE_SCAN_KEY` env or stdin, never
  argv. `--json`, `--tables`, `--timeout`. Exit code reflects the worst finding.
- **Web** (`apps/web`): a landing page plus a browser scanner that runs fully
  client-side. The key never leaves the browser; the build ships a strict CSP.
  Full-access keys (`service_role` / `sb_secret_`) are refused here.
- **MCP** (`packages/mcp`): local stdio server. Key and URL from the server
  environment, not tool arguments. Findings omit raw cell values.

### Notes

- A target-unreachable finding collapses per-check "could not reach" noise into
  one line (common when a project is paused).
- Edge-function and realtime REST probes were dropped on purpose: they were
  false signals (see `docs/SAAS_ARCHITECTURE.md`).
