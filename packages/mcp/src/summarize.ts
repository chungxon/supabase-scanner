/** Compact text summary of a scan report for an MCP tool result. */

import type { ScanReport, Severity } from "@supabase-scanner/core";
import { SEVERITY_RANK, scanLimits } from "@supabase-scanner/core";

export function summarize(report: ScanReport): string {
  const counts: Record<Severity, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, OK: 0,
  };
  for (const f of report.findings) counts[f.severity]++;

  const sorted = [...report.findings].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
  );

  const lines = [
    `Supabase scan of ${report.baseUrl}`,
    `Key: ${report.keyInfo.keyType} / ${report.keyInfo.role}`,
    `Overall: ${report.overall}`,
    `Tables: ${report.tables.length}`,
    `Counts: CRITICAL ${counts.CRITICAL}, HIGH ${counts.HIGH}, ` +
      `MEDIUM ${counts.MEDIUM}, LOW ${counts.LOW}, INFO ${counts.INFO}, OK ${counts.OK}`,
    "",
    "Findings:",
  ];
  for (const f of sorted) {
    lines.push(`- [${f.severity}] ${f.title}`);
  }
  const limits = scanLimits(report);
  if (limits.length > 0) {
    lines.push("", "Not covered by this scan:");
    for (const limit of limits) lines.push(`- ${limit}`);
  }
  return lines.join("\n");
}
