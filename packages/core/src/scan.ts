/**
 * Orchestrates the checks into a single scan. Pure and fetch-injected: the CLI,
 * MCP server, and web app all call this and only differ in how they render the
 * returned findings.
 */

import type { FetchLike, Finding, ScanContext, Severity } from "./types.js";
import { SEVERITY_RANK } from "./types.js";
import { classifyApiKey, type KeyInfo } from "./keys.js";
import { normalizeUrl } from "./util.js";
import { analyzeKey } from "./checks/analyzeKey.js";
import { enumerateTables } from "./checks/enumerateTables.js";
import { checkRls } from "./checks/rls.js";
import { checkStorage } from "./checks/storage.js";
import { checkAuth } from "./checks/auth.js";

export interface ScanInput {
  url: string;
  token: string;
  fetch: FetchLike;
  timeoutMs?: number;
  /** Allow masked sample values in findings (CLI/Web yes, MCP no). */
  includeSamples?: boolean;
  /** Table names to check besides the ones the scan finds on its own. */
  tables?: string[];
}

export interface ScanReport {
  baseUrl: string;
  keyInfo: KeyInfo;
  tables: string[];
  findings: Finding[];
  /** Highest severity present, for an at-a-glance risk level. */
  overall: Severity;
}

function highestSeverity(findings: Finding[]): Severity {
  let worst: Severity = "OK";
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[worst]) worst = f.severity;
  }
  return worst;
}

export async function scanProject(input: ScanInput): Promise<ScanReport> {
  const ctx: ScanContext = {
    baseUrl: normalizeUrl(input.url),
    token: input.token.trim(),
    fetch: input.fetch,
    timeoutMs: input.timeoutMs ?? 15_000,
    includeSamples: input.includeSamples ?? false,
  };

  const keyInfo = classifyApiKey(ctx.token);
  const findings: Finding[] = [];

  findings.push(...analyzeKey(ctx.token));

  const enumResult = await enumerateTables(ctx, input.tables);
  findings.push(...enumResult.findings);

  const tables = enumResult.enumerated;
  if (enumResult.toCheck.length > 0) {
    findings.push(...(await checkRls(ctx, enumResult.toCheck, keyInfo.role)));
  }

  findings.push(...(await checkStorage(ctx, keyInfo.role)));
  findings.push(...(await checkAuth(ctx, keyInfo.role)));

  return {
    baseUrl: ctx.baseUrl,
    keyInfo,
    tables,
    findings,
    overall: highestSeverity(findings),
  };
}
