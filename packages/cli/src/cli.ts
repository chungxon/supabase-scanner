#!/usr/bin/env node
/**
 * supabase-scan: command-line Supabase security scanner.
 *
 * The API key is read from the SUPABASE_SCAN_KEY env var or piped on stdin,
 * never from the command line (argv lands in shell history and `ps`).
 */

import { scanProject, type FetchLike, type ScanReport } from "@supabase-scanner/core";
import { renderText, renderJson } from "./render.js";

const KEY_ENV = "SUPABASE_SCAN_KEY";

interface Args {
  url?: string;
  json: boolean;
  color: boolean;
  timeoutMs: number;
  help: boolean;
  strayKey: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = {
    json: false,
    color: Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
    timeoutMs: 15_000,
    help: false,
    strayKey: false,
  };
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--json") args.json = true;
    else if (a === "--no-color") args.color = false;
    else if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--timeout") {
      const v = Number(argv[++i]);
      if (Number.isFinite(v) && v > 0) args.timeoutMs = v;
    } else positionals.push(a);
  }
  args.url = positionals[0];
  // A second positional that looks like a key was almost certainly the token on
  // the command line. Refuse to use it and warn.
  if (positionals.length > 1) args.strayKey = true;
  return args;
}

const HELP = `supabase-scan: Supabase security scanner

Usage:
  SUPABASE_SCAN_KEY=<key> supabase-scan <url> [options]
  echo "<key>" | supabase-scan <url> [options]

Options:
  --json         Output the report as JSON.
  --no-color     Disable ANSI colors.
  --timeout <ms> Per-request timeout (default 15000).
  -h, --help     Show this help.

The API key is taken from the ${KEY_ENV} env var or from stdin, never from the
command line. Scan only projects you own or are authorized to test.

Exit codes: 2 if any CRITICAL/HIGH finding, 1 if MEDIUM, 0 otherwise.`;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

async function resolveToken(): Promise<string | null> {
  const fromEnv = process.env[KEY_ENV];
  if (fromEnv && fromEnv.trim()) return fromEnv.trim();
  if (!process.stdin.isTTY) {
    const piped = (await readStdin()).trim();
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
  const args = parseArgs(process.argv.slice(2));

  if (args.help || !args.url) {
    process.stdout.write(HELP + "\n");
    process.exit(args.url ? 0 : 1);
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
      `No API key. Set ${KEY_ENV} or pipe the key on stdin. See --help.\n`,
    );
    process.exit(1);
  }

  const report = await scanProject({
    url: args.url,
    token,
    fetch: globalThis.fetch as unknown as FetchLike,
    timeoutMs: args.timeoutMs,
    includeSamples: true,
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
