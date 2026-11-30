# supabase-scan

Scan a Supabase project you own for exposed keys, missing RLS, and data
exposure, from the command line.

> Authorized self-audit only. Scan projects you own or are explicitly
> authorized to test. Not affiliated with or endorsed by Supabase Inc.

## Usage

Requires Node 22+. The key comes from the `SUPABASE_SCAN_KEY` env var or stdin,
never from the command line.

```bash
SUPABASE_SCAN_KEY="sb_publishable_..." npx supabase-scan https://xxxx.supabase.co
# or
echo "sb_publishable_..." | npx supabase-scan https://xxxx.supabase.co --json
```

Or install it globally:

```bash
npm i -g supabase-scan
SUPABASE_SCAN_KEY="..." supabase-scan https://xxxx.supabase.co --tables orders,invoices
```

Options: `--json`, `--no-color`, `--timeout <ms>` (default 15000),
`--tables <a,b>`, `--version`. An unknown option is an error, so a mistyped
flag is never read as the key.

Exit codes: `2` if any CRITICAL/HIGH finding, `1` if MEDIUM, `0` otherwise.

## Links

- Checks and security model: [GitHub](https://github.com/sown-oss/supabase-security-scanner#what-it-checks)
- Scan in the browser: [sown-oss.github.io/supabase-security-scanner](https://sown-oss.github.io/supabase-security-scanner/)
- MCP server: [`supabase-scan-mcp`](https://www.npmjs.com/package/supabase-scan-mcp)
