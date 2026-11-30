# Changelog

## 0.4.0 (2026-11-30)

### Changed

- **Full-access key scans** (`service_role` / `sb_secret_`): the key is INFO,
  not CRITICAL, rows it reads are INFO, not MEDIUM, and one LOW finding says
  RLS was not tested. Such a scan now exits 0 instead of 2, so it can run in
  CI. A public key that reads rows is still HIGH.
- **RLS**: counts rows with `limit=0`, so no row is read.

- **Package names**: on npm the CLI is `supabase-scan` and the MCP server
  `supabase-scan-mcp`, the same as their commands. Internal packages use the
  `@supabase-scan/` scope, and core is bundled into the CLI and MCP
  builds.
- **MCP**: the server reports its name as `supabase-security-scanner`.

### Added

- **CLI**: `--version` / `-v` prints the version.
- **npm**: CLI and MCP READMEs for npm, and a tag-triggered publish workflow
  with provenance.

## 0.3.0 (2026-11-29)

### Changed

- **Web**: the Supabase palette (green accent, near-black dark mode). Links and
  focus rings use a darker green on light so they pass WCAG AA.

### Added

- **Web**: a light / dark theme button on both pages. The first visit follows
  the OS; a pick is remembered and applied before first paint.
- **Web**: a Privacy & Terms page, linked from every footer.
- `SECURITY.md` for private vulnerability reports, and a `license` field in
  every `package.json`.
- **All surfaces**: the report lists what a public-key scan cannot see (writes,
  signed-in access, RPC grants, Edge Function JWT checks, storage writes,
  tables it could not name), so a clean scan does not read as "secure".
  `scanLimits()` in `packages/core`.
- **Sensitive column names**: when the OpenAPI spec is open, a table a public
  key can read is checked for column names like `password_hash` or `email`
  (`columns.sensitive_readable`, up to CRITICAL). Names come from the spec; no
  row values are read. Names that are not plain identifiers are dropped.
- Column rules match camelCase and kebab-case names (`passwordHash`), and the
  most specific pattern wins (`ip_address` is MEDIUM, not HIGH). A bare
  `token` column is HIGH; named tokens (`refresh_token`) stay CRITICAL.

### Fixed

- The "key never reaches any server" wording was inexact: the key goes to the
  Supabase project being scanned. The web pages and README now say "only to
  your own project, never to us".
- **CLI**: no longer hangs when stdin is an open pipe that never closes. The
  key is read up to the first newline, the end, or 5 seconds.
- A refused redirect (an `http://` URL, a custom domain) now says so and asks
  for the final `https://` URL, instead of reading like a network error.
- **Web**: the CSP meta tag now comes first in `<head>`, before any script.
- **MCP**: the server reports its real version instead of `0.0.0`.

## 0.2.0 (2026-11-29)

### Added

- **AI remediation prompt**: `formatForAI()` in `packages/core` turns a scan into
  a findings-only Markdown prompt to paste into any AI for concrete fixes (RLS
  SQL, dashboard settings, auth config). Secret-safe by construction: the report
  holds no API key, only an allowlist of evidence fields is rendered (never
  `sample` values such as masked e-mails or object names), and the target is
  reduced to its origin.
- **Web**: a "Copy for AI" button with a preview on the report, next to the
  findings.

## 0.1.0 (2026-11-29)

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
