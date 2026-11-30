# supabase-scan-mcp

Local MCP server (stdio) that lets an AI agent security-scan a Supabase
project you own: exposed keys, missing RLS, and data exposure.

> Authorized self-audit only. Scan projects you own or are explicitly
> authorized to test. Not affiliated with or endorsed by Supabase Inc.

## Setup

Requires Node 22+. Add the server to your MCP client config:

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

The key and the project come from the server's environment, not from tool
arguments, so an agent cannot send the key to another host. A tool call with a
different `url` is refused. Findings omit raw cell values.

## Tool

`scan_supabase`: key analysis, table enumeration, RLS/row exposure, storage
and auth checks. Optional `tables` adds your own table names to check.

## Links

- Checks and security model: [GitHub](https://github.com/sown-oss/supabase-security-scanner#what-it-checks)
- CLI: [`supabase-scan`](https://www.npmjs.com/package/supabase-scan)
