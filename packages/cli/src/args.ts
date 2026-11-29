/** Command-line parsing for supabase-scan. Pure, so it can be tested. */

export interface Args {
  url?: string;
  json: boolean;
  color: boolean;
  timeoutMs: number;
  tables: string[];
  help: boolean;
  version: boolean;
  /** A second positional: almost certainly the key typed on the command line. */
  strayKey: boolean;
  /** An option this CLI does not know, or one missing its value. */
  badOption?: string;
}

export function parseArgs(argv: string[], colorDefault: boolean): Args {
  const args: Args = {
    json: false,
    color: colorDefault,
    timeoutMs: 15_000,
    tables: [],
    help: false,
    version: false,
    strayKey: false,
  };
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    // `--opt=value` is the same as `--opt value`.
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const a = eq > 0 ? arg.slice(0, eq) : arg;
    const inline = eq > 0 ? arg.slice(eq + 1) : undefined;
    if (inline !== undefined && a !== "--timeout" && a !== "--tables") {
      args.badOption ??= arg;
    } else if (a === "--json") args.json = true;
    else if (a === "--no-color") args.color = false;
    else if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--version" || a === "-v") args.version = true;
    else if (a === "--timeout" || a === "--tables") {
      const value = inline ?? argv[++i];
      if (value === undefined || value === "" || (inline === undefined && value.startsWith("-"))) {
        args.badOption ??= a;
        if (inline === undefined && value !== undefined) i--;
        continue;
      }
      if (a === "--timeout") {
        const v = Number(value);
        if (Number.isFinite(v) && v > 0) args.timeoutMs = v;
        else args.badOption ??= a;
      } else {
        args.tables.push(...value.split(",").map((t) => t.trim()).filter(Boolean));
      }
    } else if (a.startsWith("-")) args.badOption ??= a;
    else positionals.push(a);
  }
  args.url = positionals[0];
  if (positionals.length > 1) args.strayKey = true;
  return args;
}
