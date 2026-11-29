/** Text and JSON renderers for a scan report. Pure: they return strings. */

import type { Finding, ScanReport, Severity } from "@supabase-scanner/core";
import { SEVERITY_RANK, scanLimits } from "@supabase-scanner/core";

const ANSI = {
  reset: "\u001b[0m",
  bold: "\u001b[1m",
  dim: "\u001b[2m",
  red: "\u001b[91m",
  magenta: "\u001b[95m",
  yellow: "\u001b[93m",
  blue: "\u001b[94m",
  cyan: "\u001b[96m",
  green: "\u001b[92m",
};

const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: ANSI.red,
  HIGH: ANSI.magenta,
  MEDIUM: ANSI.yellow,
  LOW: ANSI.blue,
  INFO: ANSI.cyan,
  OK: ANSI.green,
};

export interface RenderOptions {
  color: boolean;
}

function paint(text: string, codes: string, enabled: boolean): string {
  return enabled ? `${codes}${text}${ANSI.reset}` : text;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
  );
}

export function renderJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderText(report: ScanReport, opts: RenderOptions): string {
  const { color } = opts;
  const lines: string[] = [];
  const b = (t: string) => paint(t, ANSI.bold, color);
  const dim = (t: string) => paint(t, ANSI.dim, color);

  lines.push("");
  lines.push(b("Supabase Security Scan"));
  lines.push(`${b("Target:")} ${report.baseUrl}`);
  lines.push(
    `${b("Key:")}    ${report.keyInfo.keyType} / ${report.keyInfo.role}`,
  );
  lines.push(`${b("Tables:")} ${report.tables.length}`);
  lines.push("");

  const counts: Record<Severity, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, OK: 0,
  };
  for (const f of report.findings) counts[f.severity]++;

  const overallColor = SEVERITY_COLOR[report.overall];
  lines.push(
    `${b("Overall:")} ${paint(report.overall, overallColor + ANSI.bold, color)}`,
  );
  lines.push(
    dim(
      `CRITICAL ${counts.CRITICAL}  HIGH ${counts.HIGH}  MEDIUM ${counts.MEDIUM}  ` +
        `LOW ${counts.LOW}  INFO ${counts.INFO}  OK ${counts.OK}`,
    ),
  );
  lines.push("");

  for (const f of sortFindings(report.findings)) {
    const tag = paint(
      `[${f.severity}]`.padEnd(10),
      SEVERITY_COLOR[f.severity] + ANSI.bold,
      color,
    );
    lines.push(`${tag} ${f.title}`);
    if (f.detail) lines.push(dim(`           ${f.detail}`));
    const tables = f.evidence?.tables;
    if (Array.isArray(tables) && tables.length > 0) {
      lines.push(dim(`           ${tables.join(", ")}`));
    }
  }
  lines.push("");

  const limits = scanLimits(report);
  if (limits.length > 0) {
    lines.push(b("Not covered by this scan:"));
    for (const limit of limits) lines.push(dim(`  - ${limit}`));
    lines.push("");
  }

  return lines.join("\n");
}
