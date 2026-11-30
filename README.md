# Supabase Security Scanner

Scan a Supabase project you own for exposed keys, missing RLS, and data
exposure. One detection engine, three surfaces: a CLI, a browser app, and an
MCP server.

> Authorized self-audit only. Scan projects you own or are explicitly
> authorized to test.

**Try it in the browser:** [sown-oss.github.io/supabase-security-scanner](https://sown-oss.github.io/supabase-security-scanner/)

[![Demo: a leaky project, then a locked-down one, on made-up data](apps/web/public/demo-poster.jpg)](https://sown-oss.github.io/supabase-security-scanner/#demo)

The demo scans two made-up projects: a leaky one (tables readable without
RLS, sensitive columns, listable buckets, no e-mail confirmation), then a
locked-down one. Click the image to watch it. How it is recorded:
[`apps/web/demo/`](apps/web/demo/README.md).

## Layout

```
packages/core/   Detection engine. Pure TS, fetch injected, runs in Node and the browser.
packages/cli/    Command-line scanner (supabase-scan).
packages/mcp/    Local MCP server (stdio) exposing the scan as a tool.
apps/web/        Vite + React single-page scanner that runs in the browser.
docs/            Architecture and plan (see SAAS_ARCHITECTURE.md).
```

The key goes only to the Supabase project you scan, never to a server of ours:
the web app scans entirely in the browser, and
the CLI/MCP read the key from the local environment, never from the command
line. Full details and the security model are in
[`docs/SAAS_ARCHITECTURE.md`](docs/SAAS_ARCHITECTURE.md).

## Develop

Requires Node 22+ and pnpm.

```bash
pnpm install
pnpm -r build       # build in dependency order (core first)
pnpm -r test        # run all unit tests
pnpm -r typecheck   # type-check every package
```

## CLI

The key comes from the `SUPABASE_SCAN_KEY` env var or stdin, never from argv.
On npm as [`supabase-scan`](https://www.npmjs.com/package/supabase-scan).

```bash
SUPABASE_SCAN_KEY="sb_publishable_..." npx supabase-scan https://xxxx.supabase.co
# or
echo "sb_publishable_..." | npx supabase-scan https://xxxx.supabase.co --json
# check your own table names too (repeatable, or --tables=a,b)
SUPABASE_SCAN_KEY="..." npx supabase-scan https://xxxx.supabase.co --tables orders,invoices
```

From source: `pnpm -r build`, then run `node packages/cli/dist/cli.js` the same way.

Options: `--json`, `--no-color`, `--timeout <ms>` (default 15000), `--tables <a,b>`.
An unknown option is an error, so a mistyped flag is never read as the key.

Exit codes: `2` if any CRITICAL/HIGH finding, `1` if MEDIUM, `0` otherwise.

## Web

```bash
pnpm --filter @supabase-scan/core build
pnpm --filter @supabase-scan/web dev      # local dev server
pnpm --filter @supabase-scan/web build    # static build in apps/web/dist
```

The scan runs client-side. The production build ships a strict CSP whose
`connect-src` is limited to `*.supabase.co`. A full-access key
(`service_role` / `sb_secret_`) is refused on the web and directed to the CLI.

## MCP

Local stdio server. The key and the project are read from the server's
`SUPABASE_SCAN_KEY` and `SUPABASE_SCAN_URL` environment, not passed as tool
arguments, so an agent cannot send the key to another host. A tool call with a
different `url` is refused. Findings omit raw cell values.

On npm as [`supabase-scan-mcp`](https://www.npmjs.com/package/supabase-scan-mcp).
Add it to your MCP client config:

```json
{
  "mcpServers": {
    "supabase-scan": {
      "command": "npx",
      "args": ["-y", "supabase-scan-mcp"],
      "env": {
        "SUPABASE_SCAN_URL": "https://xxxx.supabase.co",
        "SUPABASE_SCAN_KEY": "sb_publishable_..."
      }
    }
  }
}
```

From source: `pnpm -r build`, then set `command` to `node` and `args` to the
absolute path of `packages/mcp/dist/server.js`.

## Release

The CLI and MCP packages bundle core, so only those two go to npm. Bump the
version in every `package.json`, move the CHANGELOG `Unreleased` notes under it,
then push a `v<version>` tag: `.github/workflows/publish-npm.yml` publishes both
with provenance.

## What it checks

| Check | Notes |
|-------|-------|
| Key analysis | Legacy JWT (role, expiry) or new `sb_publishable_`/`sb_secret_` keys. anon/publishable is INFO, not auto-HIGH. |
| Table enumeration | OpenAPI spec when the key may read it (service_role only on hosted Supabase). Otherwise a probe by name: common names, your `--tables`, and the real names PostgREST suggests on a miss. A table found with no grant is OK; one the key can query goes to the RLS check. A scan where no probe gets a clear answer (bad key, blocked network) is MEDIUM, not clean. |
| RLS / row exposure | Exact counts via `Content-Range`; flags a public key able to read rows. |
| Storage | Lists buckets; flags a public key that can enumerate buckets or list objects, and surfaces public buckets. |
| Auth | Reads public settings for disabled e-mail/phone confirmation; flags an admin endpoint reachable without `service_role`. |

Every check is role-aware: access a `service_role` key has by design is INFO,
the same access by a public key is the finding. A full-access scan adds one
LOW "RLS not tested" and exits 0. It cannot tell where the key came from, so a
secret key found in a client bundle is your finding, not the scan's. Edge-function and realtime
probes from the legacy scanner were dropped on purpose: `/functions/v1/` does
not list functions (that needs the Management API) and realtime is a WebSocket,
so those REST probes were false signals.

## Disclaimer

For authorized security testing only. Unauthorized scanning may violate terms of
service and applicable laws.

Not affiliated with or endorsed by Supabase Inc. Supabase is a trademark of
Supabase Inc.
