# Supabase Security Scanner

A Python script to scan your Supabase project for security vulnerabilities, enumerates accessible tables, and detects sensitive data exposure automatically.

## Requirements

- Python 3.10+
- No external dependencies

## Usage

```bash
python3 scan.py <supabase-url> <jwt-token>
```

### Examples

```bash
# With full URL
python3 scan.py https://xxxxx.supabase.co eyJhbGciOiJIUzI1NiIs...

# Without https:// prefix (auto-added)
python3 scan.py xxxxx.supabase.co eyJhbGciOiJIUzI1NiIs...
```

## What It Scans

| # | Check | Description |
|---|-------|-------------|
| 1 | **Key Analysis** | Decodes legacy JWT (role, expiry, algorithm) or classifies new `sb_publishable_`/`sb_secret_` keys |
| 2 | **Table Enumeration** | Discovers accessible tables via OpenAPI spec + brute-force common names |
| 3 | **Sensitive Data Exposure** | Flags columns matching PII patterns (passwords, emails, SSNs, etc.) |
| 4 | **RLS Check** | Tests Row Level Security enforcement with row counts |
| 5 | **Storage Buckets** | Lists buckets, checks public/private status, enumerates files |
| 6 | **Auth Endpoints** | Probes admin user lists, audit logs, auth settings |
| 7 | **Edge Functions** | Enumerates deployed edge functions |
| 8 | **Realtime** | Checks realtime channel accessibility |

## Severity Levels

- 🔴 **CRITICAL** — Immediate action required (e.g., exposed service_role key)
- 🟣 **HIGH** — Significant security issue (e.g., PII exposure, public buckets)
- 🟡 **MEDIUM** — Review recommended (e.g., accessible username columns)
- 🔵 **INFO** — Informational finding
- 🟢 **OK** — Properly secured

## Disclaimer

This tool is intended for **authorized security testing only**. Only scan Supabase projects that you own or have explicit permission to test. Unauthorized scanning may violate terms of service and applicable laws.
