/**
 * Row Level Security check. For each table, one request with `limit=0` and
 * `count=exact` returns the total row count in the `Content-Range` header
 * (a star, a slash, then the count) and an empty body, so no row is read.
 * Checked on 2026-11-30 against a hosted project: a readable table with 10
 * rows answered 206 with a count of 10 and `[]`, a denied one 401, the same
 * as without the limit.
 *
 * The real signal is: can a public/limited key read rows at all from a table
 * that should be protected? A service_role key bypasses RLS entirely, so for it
 * the check cannot assess policies and says so (LOW, so the scan still exits 0
 * in CI). Rows a non-public key reads are expected, so their counts are INFO.
 */

import type { Finding, ScanContext } from "../types.js";
import { request } from "../http.js";
import { isPublicRole } from "../keys.js";
import { parseContentRangeCount } from "../util.js";

export async function checkRls(
  ctx: ScanContext,
  tables: string[],
  role: string,
): Promise<Finding[]> {
  const findings: Finding[] = [];

  if (role === "service_role") {
    findings.push({
      ruleId: "rls.service_role_bypass",
      severity: "LOW",
      category: "RLS",
      title: "Full-access key: RLS not tested",
      detail: "Rerun with the anon or publishable key to test public access.",
    });
  }

  const publicKey = isPublicRole(role);

  for (const table of tables) {
    const res = await request(ctx, `/rest/v1/${encodeURIComponent(table)}?select=*&limit=0`, {
      headers: { Prefer: "count=exact" },
    });

    if (res.status === null) {
      findings.push({
        ruleId: "rls.check_failed",
        severity: "INFO",
        category: "RLS",
        title: `${table}: could not be checked`,
        detail: res.error,
      });
      continue;
    }

    if (res.status !== 200 && res.status !== 206) {
      findings.push({
        ruleId: "rls.table_inaccessible",
        severity: "OK",
        category: "RLS",
        title: `${table}: not readable with this key`,
        evidence: { status: res.status },
      });
      continue;
    }

    const count = parseContentRangeCount(res.headers?.get("Content-Range") ?? null);

    if (count === null) {
      findings.push({
        ruleId: "rls.count_unknown",
        severity: "INFO",
        category: "RLS",
        title: `${table}: readable, row count unknown`,
        evidence: { table },
      });
    } else if (count === 0) {
      findings.push({
        ruleId: "rls.table_empty_or_protected",
        severity: "OK",
        category: "RLS",
        title: `${table}: 0 rows visible to this key`,
        evidence: { rows: 0 },
      });
    } else if (publicKey) {
      findings.push({
        ruleId: "rls.public_read",
        severity: "HIGH",
        category: "RLS",
        title: `${table}: ${count.toLocaleString()} row(s) readable by a public key`,
        detail: "A public/limited key should not read protected data. Check RLS.",
        evidence: { rows: count, table },
      });
    } else {
      findings.push({
        ruleId: "rls.rows_visible",
        severity: "INFO",
        category: "RLS",
        title: `${table}: ${count.toLocaleString()} row(s) visible to this key`,
        evidence: { rows: count },
      });
    }
  }

  return findings;
}
