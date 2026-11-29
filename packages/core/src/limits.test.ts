import { describe, it, expect } from "vitest";
import type { Finding } from "./types.js";
import type { ScanReport } from "./scan.js";
import { SCAN_LIMITS, scanLimits } from "./limits.js";

function report(ruleIds: string[]): ScanReport {
  const findings: Finding[] = ruleIds.map((ruleId) => ({
    ruleId,
    severity: "INFO",
    category: "X",
    title: ruleId,
  }));
  return {
    baseUrl: "https://x.supabase.co",
    keyInfo: { keyType: "jwt", role: "anon" },
    tables: [],
    findings,
    overall: "INFO",
  };
}

describe("scanLimits", () => {
  it("is empty when the target was never reached", () => {
    expect(scanLimits(report(["scan.target_unreachable"]))).toEqual([]);
  });

  it("says tables were guessed when the spec was hidden", () => {
    const limits = scanLimits(report(["tables.spec_hidden"]));
    expect(limits.slice(0, SCAN_LIMITS.length)).toEqual(SCAN_LIMITS);
    expect(limits.at(-2)).toContain("common names and names you add");
    expect(limits.at(-1)).toContain("Column names: not checked");
  });

  it("only notes the schema when the spec listed every table", () => {
    const limits = scanLimits(report(["tables.enumerable"]));
    expect(limits.at(-1)).toBe("Tables: only the public schema is checked.");
  });
});
