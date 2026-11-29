import { describe, it, expect } from "vitest";
import type { ScanReport } from "@supabase-scanner/core";
import { summarize } from "./summarize.js";

const report: ScanReport = {
  baseUrl: "https://x.supabase.co",
  keyInfo: { keyType: "new", role: "service_role" },
  tables: ["users"],
  overall: "CRITICAL",
  findings: [
    {
      ruleId: "key.secret_exposed",
      severity: "CRITICAL",
      category: "Key",
      title: "sb_secret_ key: full access",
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
