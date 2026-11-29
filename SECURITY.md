# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in this tool.

Report it privately through GitHub:
[Report a vulnerability](https://github.com/sown-oss/supabase-security-scanner/security/advisories/new)
(the Security tab of this repo). If that form is not available, open an issue
that asks for a private contact, with no details in it.

Include:

- which surface is affected: web, CLI, MCP, or the core engine
- the version (see `CHANGELOG.md`) or the commit
- steps to reproduce, and what you expected

Never put a real API key in a report, above all a `service_role` /
`sb_secret_` key. Use a throwaway test project.

This is a small open-source project, so replies are best effort.

## Supported versions

Only the latest release and the live demo get fixes.

## Scope

In scope, for example:

- a way for the API key to leave the browser (web) or the local environment
  (CLI, MCP)
- a bypass of the web page's CSP, or of its refusal of full-access keys
- findings, the JSON output, or the "Copy for AI" text exposing data they
  should not, such as raw row values or unmasked samples

Out of scope:

- findings about your own Supabase project's setup: finding those is what the
  tool is for
- vulnerabilities in Supabase itself: report those to Supabase
