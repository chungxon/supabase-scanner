/**
 * Table enumeration via the PostgREST OpenAPI spec, with a probe by name when
 * the spec is not available.
 *
 * Hosted Supabase serves the spec (`GET /rest/v1/`) to the service_role key
 * only, so with a public key the probe is the normal path, not a fallback.
 * The probe reads what PostgREST answers for each name:
 *
 * - 200/206: the key can query the table. Whether it sees rows is decided
 *   later by the RLS check (RLS often returns 0 rows, which is fine).
 * - 401/403 with code 42501: the table exists, the key has no grant on it.
 * - 404 with code PGRST205: no such table. Its hint names the closest real
 *   table ("Perhaps you meant the table 'public.x'"), which is probed next.
 * - Anything else (a bad key, rate limiting, a network error): no answer.
 *
 * Listed or found does not mean readable: readability is the RLS check's job.
 */

import type { Finding, ScanContext } from "../types.js";
import { request } from "../http.js";

/** Common table names, in plural and singular form: a near miss makes the
 *  PGRST205 hint name the real table. */
const COMMON_TABLES = [
  "users", "profiles", "accounts", "customers", "orders", "payments",
  "transactions", "invoices", "products", "items", "categories", "posts",
  "comments", "messages", "notifications", "sessions", "logs", "events",
  "analytics", "settings", "configurations", "permissions", "roles", "files",
  "documents", "uploads", "media", "subscriptions", "plans", "billing",
  "contacts", "leads", "organizations", "teams",
  "user", "profile", "account", "customer", "order", "payment", "item",
  "post", "comment", "message", "notification", "event", "setting", "file",
  "document", "device", "devices", "task", "tasks", "todo", "todos", "note",
  "notes", "project", "projects", "member", "members", "chat", "chats",
];

/** Most probes of built-in and hinted names. The caller's names are always
 *  probed, on top of this. */
export const MAX_PROBES = 150;
/** Probes in flight at once. */
const CONCURRENCY = 6;

/** A plain identifier in the `public` schema (the one PostgREST serves). */
const TABLE_NAME = /^[A-Za-z_][A-Za-z0-9_$]{0,62}$/;
const HINT = /Perhaps you meant the table '(?:(\w+)\.)?([A-Za-z0-9_$]+)'/;

export interface EnumerateResult {
  /** Every table known to exist: from the spec, or found by the probe. */
  enumerated: string[];
  /** Tables to hand to the RLS check (the key can query them). */
  toCheck: string[];
  findings: Finding[];
  /** Column names per table, from the OpenAPI spec when it is open. */
  columns?: Record<string, string[]>;
}

function tablesFromOpenApi(data: unknown): string[] {
  if (!data || typeof data !== "object") return [];
  const obj = data as Record<string, unknown>;
  const definitions = obj.definitions;
  if (definitions && typeof definitions === "object") {
    return Object.keys(definitions as Record<string, unknown>);
  }
  const paths = obj.paths;
  if (paths && typeof paths === "object") {
    return Object.keys(paths as Record<string, unknown>)
      .map((p) => p.replace(/^\//, ""))
      .filter((name) => name.length > 0 && !name.startsWith("rpc/"));
  }
  return [];
}

// A spec is server-controlled text: keep plain names only, so no control
// characters or prose reach a terminal or an AI prompt.
const COLUMN_NAME = /^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/;
const MAX_COLUMNS_PER_TABLE = 300;

/** Column names per table from the spec's `definitions.<table>.properties`. */
export function columnsFromOpenApi(data: unknown): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  if (!data || typeof data !== "object") return out;
  const definitions = (data as Record<string, unknown>).definitions;
  if (!definitions || typeof definitions !== "object") return out;
  for (const [table, def] of Object.entries(definitions as Record<string, unknown>)) {
    const props = def && typeof def === "object"
      ? (def as Record<string, unknown>).properties
      : undefined;
    if (props && typeof props === "object") {
      out[table] = Object.keys(props)
        .filter((name) => COLUMN_NAME.test(name))
        .slice(0, MAX_COLUMNS_PER_TABLE);
    }
  }
  return out;
}

function field(data: unknown, name: string): string | undefined {
  if (data && typeof data === "object" && name in data) {
    const value = (data as Record<string, unknown>)[name];
    return typeof value === "string" ? value : undefined;
  }
  return undefined;
}

/** The table a PGRST205 hint names, when it is in the `public` schema. */
function hintedTable(data: unknown): string | undefined {
  const match = HINT.exec(field(data, "hint") ?? "");
  if (!match) return undefined;
  const [, schema, table] = match;
  return schema === undefined || schema === "public" ? table : undefined;
}

/**
 * Split names into valid ones (unique, in order, a leading `public.` dropped)
 * and rejected ones. Blank entries are ignored.
 */
export function cleanTableNames(names: Iterable<string>): {
  names: string[];
  rejected: string[];
} {
  const out: string[] = [];
  const rejected: string[] = [];
  for (const raw of names) {
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    const name = trimmed.replace(/^public\./i, "");
    if (!TABLE_NAME.test(name)) {
      if (!rejected.includes(trimmed)) rejected.push(trimmed);
    } else if (!out.includes(name)) {
      out.push(name);
    }
  }
  return { names: out, rejected };
}

type ProbeOutcome = "readable" | "denied" | "missing" | "unknown";

interface ProbeResult {
  readable: string[];
  denied: string[];
  hinted: string[];
  /** How many names PostgREST said do not exist. */
  missing: number;
  /** Names that got no clear answer, with what came back for the first. */
  unknown: string[];
  sample?: { status: number | null; code?: string; error?: string };
  /** Names left unprobed when the limit was reached. */
  skipped: number;
}

async function probe(
  ctx: ScanContext,
  own: string[],
  builtIn: string[],
): Promise<ProbeResult> {
  const queue = [...own, ...builtIn];
  const seen = new Set(queue);
  const outcome = new Map<string, ProbeOutcome>();
  const hinted: string[] = [];
  const limit = own.length + MAX_PROBES;
  let sent = 0;
  let sample: ProbeResult["sample"];

  // A worker that finds the queue empty stops. One that pushes a hint keeps
  // looping, so it probes the hint itself.
  async function worker(): Promise<void> {
    while (sent < limit) {
      const table = queue.shift();
      if (table === undefined) return;
      sent++;
      const res = await request(
        ctx,
        `/rest/v1/${encodeURIComponent(table)}?select=*&limit=0`,
      );
      const code = field(res.data, "code");
      if (res.status === 200 || res.status === 206) {
        outcome.set(table, "readable");
      } else if ((res.status === 401 || res.status === 403) && code === "42501") {
        outcome.set(table, "denied");
      } else if (res.status === 404 && code === "PGRST205") {
        outcome.set(table, "missing");
        const next = hintedTable(res.data);
        if (next && !seen.has(next)) {
          seen.add(next);
          hinted.push(next);
          // Hints are the best leads: probe them before the rest.
          queue.unshift(next);
        }
      } else {
        outcome.set(table, "unknown");
        sample ??= { status: res.status, code, error: res.error };
      }
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, worker));

  const pick = (o: ProbeOutcome) =>
    [...outcome].filter(([, v]) => v === o).map(([k]) => k);
  return {
    readable: pick("readable"),
    denied: pick("denied"),
    hinted,
    missing: pick("missing").length,
    unknown: pick("unknown"),
    sample,
    skipped: queue.length,
  };
}

/** Probes PostgREST answered clearly. A miss counts: it took the key to say
 *  so. */
function answeredCount(result: ProbeResult): number {
  return result.readable.length + result.denied.length + result.missing;
}

function probeFindings(result: ProbeResult, answered: number): Finding[] {
  const findings: Finding[] = [];
  const { readable, denied, hinted, unknown, sample, skipped } = result;

  if (answered === 0) {
    findings.push({
      ruleId: "tables.probe_failed",
      severity: "MEDIUM",
      category: "Tables",
      title: "Could not check any table: no probe got a clear answer",
      detail:
        "Check the key and URL. A bad or expired key, rate limiting or a " +
        "network block gives this.",
      evidence: { ...sample },
    });
    return findings;
  }
  if (unknown.length > 0) {
    findings.push({
      ruleId: "tables.probe_incomplete",
      severity: "INFO",
      category: "Tables",
      title: `${unknown.length} table probe(s) got no clear answer`,
      evidence: { tables: unknown, ...sample },
    });
  }
  if (skipped > 0) {
    findings.push({
      ruleId: "tables.probe_limit",
      severity: "INFO",
      category: "Tables",
      title: `${skipped} name(s) left unprobed: probe limit reached`,
    });
  }
  if (hinted.length > 0) {
    findings.push({
      ruleId: "tables.name_hint",
      severity: "LOW",
      category: "Tables",
      title: `Error hints revealed ${hinted.length} table name(s)`,
      detail:
        "PostgREST suggests the closest table name on a miss. Names alone are " +
        "not a leak while grants and RLS hold.",
      evidence: { tables: hinted },
    });
  }
  if (denied.length > 0) {
    findings.push({
      ruleId: "tables.denied",
      severity: "OK",
      category: "Tables",
      title: `${denied.length} table(s) found, no access with this key`,
      evidence: { tables: denied },
    });
  }
  if (readable.length > 0) {
    findings.push({
      ruleId: "tables.queryable",
      severity: "INFO",
      category: "Tables",
      title: `${readable.length} table(s) queryable with this key`,
      detail: "The key has a grant on them. The RLS check counts visible rows.",
      evidence: { tables: readable },
    });
  }
  if (readable.length === 0 && denied.length === 0) {
    findings.push({
      ruleId: "tables.none_found",
      severity: "INFO",
      category: "Tables",
      title: "No table found by name",
      detail: "Add your own table names to check them.",
    });
  }
  return findings;
}

export async function enumerateTables(
  ctx: ScanContext,
  extraTables: string[] = [],
): Promise<EnumerateResult> {
  const findings: Finding[] = [];
  const { names: extra, rejected } = cleanTableNames(extraTables);

  if (rejected.length > 0) {
    findings.push({
      ruleId: "tables.bad_names",
      severity: "INFO",
      category: "Tables",
      title: `${rejected.length} table name(s) skipped: not a plain identifier`,
      evidence: { tables: rejected },
    });
  }

  const res = await request(ctx, "/rest/v1/");

  if (res.status === null) {
    findings.push({
      ruleId: "tables.rest_unreachable",
      severity: "INFO",
      category: "Tables",
      title: "REST API could not be reached from this environment",
      detail: res.error,
    });
    return { enumerated: [], toCheck: [], findings };
  }

  const fromSpec = res.status === 200 ? tablesFromOpenApi(res.data) : [];

  if (fromSpec.length > 0) {
    findings.push({
      ruleId: "tables.enumerable",
      severity: "LOW",
      category: "Tables",
      title: `${fromSpec.length} table(s) listed via the OpenAPI spec`,
      detail: "Listed does not mean readable; the RLS check measures access.",
      evidence: { tables: fromSpec },
    });
    // The caller's names the spec does not list: probed, so a typo is not
    // reported as a protected table.
    const unlisted = extra.filter((t) => !fromSpec.includes(t));
    const columns = columnsFromOpenApi(res.data);
    if (unlisted.length === 0) {
      return { enumerated: fromSpec, toCheck: fromSpec, findings, columns };
    }
    const result = await probe(ctx, unlisted, []);
    findings.push(...probeFindings(result, answeredCount(result)));
    return {
      enumerated: [...fromSpec, ...result.readable, ...result.denied],
      toCheck: [...fromSpec, ...result.readable],
      findings,
      columns,
    };
  }

  const builtIn = cleanTableNames(COMMON_TABLES).names.filter(
    (t) => !extra.includes(t),
  );
  const result = await probe(ctx, extra, builtIn);
  const answered = answeredCount(result);

  if ((res.status === 401 || res.status === 403) && answered > 0) {
    findings.push({
      ruleId: "tables.spec_hidden",
      severity: "OK",
      category: "Tables",
      title: "Table list (OpenAPI) is hidden from this key",
      detail: "Expected on hosted Supabase. Tables were probed by name instead.",
    });
  }
  findings.push(...probeFindings(result, answered));

  return {
    enumerated: [...result.readable, ...result.denied],
    toCheck: result.readable,
    findings,
  };
}
