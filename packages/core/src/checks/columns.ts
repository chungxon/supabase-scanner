/**
 * Sensitive column names on tables a public key can read. Names come from the
 * OpenAPI spec only (when it is open), so no row values are read.
 */

import type { Finding, Severity } from "../types.js";
import { SEVERITY_RANK } from "../types.js";
import { classifyColumn } from "../rules/columns.js";

export function checkColumns(
  columns: Record<string, string[]>,
  rlsFindings: Finding[],
): Finding[] {
  const findings: Finding[] = [];
  for (const f of rlsFindings) {
    // Readable by a public key: rows counted, or readable with no count.
    if (f.ruleId !== "rls.public_read" && f.ruleId !== "rls.count_unknown") continue;
    const table = f.evidence?.table;
    if (typeof table !== "string") continue;

    const matches: { column: string; severity: Severity }[] = [];
    for (const column of columns[table] ?? []) {
      const match = classifyColumn(column);
      if (match) matches.push({ column, severity: match.severity });
    }
    if (matches.length === 0) continue;

    matches.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
    findings.push({
      ruleId: "columns.sensitive_readable",
      severity: matches[0]!.severity,
      category: "RLS",
      title: `${table}: sensitive columns readable by a public key`,
      detail:
        `Columns: ${matches.map((m) => `${m.column} (${m.severity})`).join(", ")}. ` +
        "Names come from the API spec; no row values were read.",
      evidence: { tables: [table], columns: matches.map((m) => m.column) },
    });
  }
  return findings;
}
