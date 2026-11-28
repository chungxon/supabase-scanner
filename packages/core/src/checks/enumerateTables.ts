/**
 * Table enumeration via the PostgREST OpenAPI spec, with a brute-force fallback
 * over common table names.
 *
 * Important distinction: a table appearing in the OpenAPI spec means it is
 * *listed*, not necessarily *readable*. Readability is decided later by the RLS
 * check. So enumeration alone is only informational.
 */

import type { Finding, ScanContext } from "../types.js";
import { request } from "../http.js";

const COMMON_TABLES = [
  "users", "profiles", "accounts", "customers", "orders", "payments",
  "transactions", "invoices", "products", "items", "categories", "posts",
  "comments", "messages", "notifications", "sessions", "logs", "events",
  "analytics", "settings", "configurations", "permissions", "roles", "files",
  "documents", "uploads", "media", "subscriptions", "plans", "billing",
  "contacts", "leads", "organizations", "teams",
];

export interface EnumerateResult {
  /** Tables listed by the OpenAPI spec (enumerable, not necessarily readable). */
  enumerated: string[];
  /** Tables confirmed readable by the brute-force probe. */
  readableByProbe: string[];
  findings: Finding[];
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

export async function enumerateTables(
  ctx: ScanContext,
): Promise<EnumerateResult> {
  const findings: Finding[] = [];

  const res = await request(ctx, "/rest/v1/");

  if (res.status === null) {
    findings.push({
      ruleId: "tables.rest_unreachable",
      severity: "INFO",
      category: "Tables",
      title: "REST API could not be reached from this environment",
      detail: res.error,
    });
    return { enumerated: [], readableByProbe: [], findings };
  }

  if (res.status === 401 || res.status === 403) {
    findings.push({
      ruleId: "tables.rest_restricted",
      severity: "OK",
      category: "Tables",
      title: "REST API rejects this key without further access",
    });
    return { enumerated: [], readableByProbe: [], findings };
  }

  let enumerated = tablesFromOpenApi(res.data);

  if (enumerated.length > 0) {
    findings.push({
      ruleId: "tables.enumerable",
      severity: "LOW",
      category: "Tables",
      title: `${enumerated.length} table(s) listed via the OpenAPI spec`,
      detail: "Listed does not mean readable; the RLS check measures access.",
      evidence: { tables: enumerated },
    });
  }

  // Fallback: probe common names when the spec told us nothing.
  const readableByProbe: string[] = [];
  if (enumerated.length === 0) {
    for (const table of COMMON_TABLES) {
      const probe = await request(ctx, `/rest/v1/${table}?select=*&limit=1`, {
        headers: { Range: "0-0" },
      });
      if (probe.status === 200 || probe.status === 206) {
        readableByProbe.push(table);
      }
    }
    if (readableByProbe.length > 0) {
      enumerated = readableByProbe;
      findings.push({
        ruleId: "tables.readable_by_probe",
        severity: "HIGH",
        category: "Tables",
        title: `${readableByProbe.length} common table(s) readable with this key`,
        detail: "These responded to a direct read, so the key can read them.",
        evidence: { tables: readableByProbe },
      });
    }
  }

  return { enumerated, readableByProbe, findings };
}
