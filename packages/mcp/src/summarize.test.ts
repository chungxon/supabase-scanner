import { describe, it, expect } from "vitest";
import type { ScanReport } from "@supabase-scanner/core";
import { summarize } from "./summarize.js";

const report: ScanReport = {
  baseUrl: "https://x.supabase.co",
  keyInfo: { keyType: "jwt", role: "anon" },
  tables: ["users"],
  overall: "CRITICAL",
  findings: [
    {
      ruleId: "columns.sensitive_readable",
      severity: "CRITICAL",
      category: "Columns",
      title: "users.password_hash readable by a public key",
    },
    { ruleId: "key.anon", severity: "INFO", category: "Key", title: "note" },
  ],
};

describe("summarize", () => {
  it("includes the target, overall, and severity-sorted findings", () => {
    const text = summarize(report);
    expect(text).toContain("https://x.supabase.co");
    expect(text).toContain("Overall: CRITICAL");
    expect(text.indexOf("[CRITICAL]")).toBeLessThan(text.indexOf("[INFO]"));
  });

  it("ends with what the scan cannot see", () => {
    const text = summarize(report);
    expect(text).toContain("Not covered by this scan:");
    expect(text.indexOf("Not covered")).toBeGreaterThan(text.indexOf("[INFO]"));
  });
});
