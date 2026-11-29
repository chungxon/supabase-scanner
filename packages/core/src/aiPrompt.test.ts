import { describe, it, expect } from "vitest";
import type { ScanReport } from "./scan.js";
import { formatForAI } from "./aiPrompt.js";

function report(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    baseUrl: "https://demo.supabase.co",
    keyInfo: { keyType: "jwt", role: "anon" },
    tables: ["users", "orders"],
    overall: "HIGH",
    findings: [
      {
        ruleId: "rls.public_read",
        severity: "HIGH",
        category: "RLS",
        title: "A public key can read rows from users",
        detail: "Anyone with the anon key can read this table.",
        evidence: { rows: 1500, tables: ["users"] },
      },
      {
        ruleId: "auth.admin_users_exposed",
        severity: "CRITICAL",
        category: "Auth",
        title: "Admin user list is reachable",
        // A masked e-mail sample must never reach the prompt.
        evidence: { users: 3, sample: ["a***@example.com", "b***@example.com"] },
      },
      {
        ruleId: "key.anon",
        severity: "INFO",
        category: "Key",
        title: "anon key: public by design",
      },
      {
        ruleId: "storage.restricted",
        severity: "OK",
        category: "Storage",
        title: "No storage buckets visible to this key",
      },
    ],
    ...overrides,
  };
}

describe("formatForAI", () => {
  it("builds a prompt with the findings, severity-ordered, OK excluded", () => {
    const out = formatForAI(report());
    expect(out).toContain("# Supabase security scan");
    expect(out).toContain("Target: https://demo.supabase.co");
    expect(out).toContain("Key: jwt / anon");
    // CRITICAL is listed before HIGH before INFO.
    const iCritical = out.indexOf("Admin user list is reachable");
    const iHigh = out.indexOf("A public key can read rows");
    const iInfo = out.indexOf("public by design");
    expect(iCritical).toBeGreaterThan(-1);
    expect(iCritical).toBeLessThan(iHigh);
    expect(iHigh).toBeLessThan(iInfo);
    // OK findings are counted, not listed as a section.
    expect(out).not.toContain("### [OK]");
    expect(out).toContain("OK 1");
  });

  it("never leaks masked samples or the raw evidence.sample field", () => {
    const out = formatForAI(report());
    expect(out).not.toContain("@example.com");
    expect(out).not.toContain("sample");
    // Allowlisted evidence is still shown.
    expect(out).toContain("Rows readable: 1500");
    expect(out).toContain("Users: 3");
  });

  it("handles a clean report with nothing to fix", () => {
    const out = formatForAI(
      report({
        overall: "OK",
        findings: [
          {
            ruleId: "storage.restricted",
            severity: "OK",
            category: "Storage",
            title: "No storage buckets visible to this key",
          },
        ],
      }),
    );
    expect(out).toContain("No findings need action");
    expect(out).not.toContain("### [");
  });

  it("renders only allowlisted evidence; drops unknown, error, and sample fields", () => {
    const out = formatForAI(
      report({
        overall: "HIGH",
        findings: [
          {
            ruleId: "storage.objects_readable",
            severity: "HIGH",
            category: "Storage",
            title: "Objects are readable",
            evidence: {
              bucket: "public-bucket",
              status: 200,
              code: "SECRET_CODE",
              error: "SECRET_ERROR",
              objects: ["path/to/secret.png"],
              sample: ["masked/secret.png"],
              injected: "LEAK_TOKEN",
              table: "LEAK_TABLE_FIELD",
            },
          },
        ],
      }),
    );
    expect(out).toContain("Bucket: public-bucket");
    for (const leak of [
      "SECRET_CODE",
      "SECRET_ERROR",
      "path/to/secret.png",
      "masked/secret.png",
      "LEAK_TOKEN",
      "LEAK_TABLE_FIELD",
      "status",
    ]) {
      expect(out).not.toContain(leak);
    }
  });

  it("strips userinfo and query from the target URL", () => {
    const out = formatForAI(
      report({
        baseUrl: "https://user:pass@demo.supabase.co/rest?apikey=SECRETKEY",
      }),
    );
    expect(out).toContain("Target: https://demo.supabase.co");
    expect(out).not.toContain("SECRETKEY");
    expect(out).not.toContain("user:pass");
  });

  it("lists what the scan cannot see, but not when the target was unreachable", () => {
    expect(formatForAI(report())).toContain("## What this scan cannot see");
    expect(formatForAI(report())).toContain("Edge Functions");
    const out = formatForAI(
      report({
        overall: "INFO",
        findings: [
          {
            ruleId: "scan.target_unreachable",
            severity: "INFO",
            category: "Scan",
            title: "Target not reachable, so the scan could not run",
          },
        ],
      }),
    );
    expect(out).not.toContain("What this scan cannot see");
  });

  it("orders a mix of severities and keeps ties in input order", () => {
    const out = formatForAI(
      report({
        overall: "MEDIUM",
        findings: [
          { ruleId: "a", severity: "INFO", category: "X", title: "info one" },
          { ruleId: "b", severity: "MEDIUM", category: "X", title: "medium one" },
          { ruleId: "c", severity: "INFO", category: "X", title: "info two" },
        ],
      }),
    );
    const iMed = out.indexOf("medium one");
    const iInfo1 = out.indexOf("info one");
    const iInfo2 = out.indexOf("info two");
    expect(iMed).toBeLessThan(iInfo1);
    expect(iInfo1).toBeLessThan(iInfo2);
  });
});
