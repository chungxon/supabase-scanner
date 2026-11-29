#!/usr/bin/env node
/**
 * supabase-scan: command-line Supabase security scanner.
 *
 * The API key is read from the SUPABASE_SCAN_KEY env var or piped on stdin,
 * never from the command line (argv lands in shell history and `ps`).
 */

import { createRequire } from "node:module";
import { scanProject, type FetchLike, type ScanReport } from "@supabase-scanner/core";
import { renderText, renderJson } from "./render.js";
import { parseArgs } from "./args.js";
import { readKeyFromStream, STDIN_WAIT_MS } from "./stdin.js";

const KEY_ENV = "SUPABASE_SCAN_KEY";

// package.json sits one level up from both src/ and dist/.
const { version } = createRequire(import.meta.url)("../package.json") as {
  version: string;
};

const HELP = `supabase-scan: Supabase security scanner

Usage:
  SUPABASE_SCAN_KEY=<key> supabase-scan <url> [options]
  echo "<key>" | supabase-scan <url> [options]

Options:
  --json         Output the report as JSON.
  --no-color     Disable ANSI colors.
  --tables <a,b> Also check these tables (repeatable). Public keys cannot
                 list tables on hosted Supabase, so the scan only finds
                 common names and the ones error hints reveal.
  --timeout <ms> Per-request timeout (default 15000).
  -v, --version  Show the version.
  -h, --help     Show this help.

The API key is taken from the ${KEY_ENV} env var or from stdin, never from the
command line. Scan only projects you own or are authorized to test.

Exit codes: 2 if any CRITICAL/HIGH finding, 1 if MEDIUM, 0 otherwise.`;

async function resolveToken(): Promise<string | null> {
  const fromEnv = process.env[KEY_ENV];
  if (fromEnv && fromEnv.trim()) return fromEnv.trim();
  if (!process.stdin.isTTY) {
    const piped = (await readKeyFromStream(process.stdin))?.trim();
    if (piped) return piped;
  }
  return null;
}

function exitCodeFor(report: ScanReport): number {
  if (report.overall === "CRITICAL" || report.overall === "HIGH") return 2;
  if (report.overall === "MEDIUM") return 1;
  return 0;
}

async function main(): Promise<void> {
  const args = parseArgs(
    process.argv.slice(2),
    Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
  );

  if (args.version) {
    process.stdout.write(`${version}\n`);
    process.exit(0);
  }
  if (args.help || !args.url) {
    process.stdout.write(HELP + "\n");
    process.exit(args.url ? 0 : 1);
  }
  if (args.badOption) {
    process.stderr.write(`Unknown option or missing value: ${args.badOption}. See --help.\n`);
    process.exit(1);
  }
  if (args.strayKey) {
    process.stderr.write(
      `Refusing to read a key from the command line. Pass it via ${KEY_ENV} ` +
        `or stdin instead.\n`,
    );
    process.exit(1);
  }

  const token = await resolveToken();
  if (!token) {
    process.stderr.write(
      `No API key. Set ${KEY_ENV} or pipe the key on stdin ` +
        `(read for up to ${STDIN_WAIT_MS / 1000}s). See --help.\n`,
    );
    process.exit(1);
  }

  const report = await scanProject({
    url: args.url,
    token,
    fetch: globalThis.fetch as unknown as FetchLike,
    timeoutMs: args.timeoutMs,
    includeSamples: true,
    tables: args.tables,
  });

  process.stdout.write(
    (args.json ? renderJson(report) : renderText(report, { color: args.color })) +
      "\n",
  );
  process.exit(exitCodeFor(report));
}

main().catch((err: unknown) => {
  process.stderr.write(`Scan failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
