import { describe, it, expect } from "vitest";
import type { ScanReport } from "@supabase-scanner/core";
import { renderJson, renderText } from "./render.js";

const report: ScanReport = {
  baseUrl: "https://x.supabase.co",
  keyInfo: { keyType: "jwt", role: "anon" },
  tables: ["users"],
  overall: "HIGH",
  findings: [
    { ruleId: "key.anon", severity: "INFO", category: "Key", title: "anon key" },
    {
      ruleId: "rls.public_read",
      severity: "HIGH",
      category: "RLS",
      title: "users: 1,500 row(s) readable by a public key",
      detail: "Check RLS.",
    },
  ],
};

describe("renderJson", () => {
  it("round-trips the report", () => {
    expect(JSON.parse(renderJson(report))).toEqual(report);
  });
});

describe("renderText", () => {
  it("includes target, overall, and findings without color codes", () => {
    const out = renderText(report, { color: false });
    expect(out).toContain("https://x.supabase.co");
    expect(out).toContain("Overall:");
    expect(out).toContain("HIGH");
    expect(out).toContain("users: 1,500 row(s) readable by a public key");
    // No ANSI escapes when color is off.
    expect(out).not.toContain("\u001b[");
  });

  it("lists what the scan cannot see after the findings", () => {
    const out = renderText(report, { color: false });
    expect(out).toContain("Not covered by this scan:");
    expect(out.indexOf("Not covered")).toBeGreaterThan(out.indexOf("[INFO]"));
  });

  it("sorts the most severe finding first", () => {
    const out = renderText(report, { color: false });
    expect(out.indexOf("[HIGH]")).toBeLessThan(out.indexOf("[INFO]"));
  });
});
