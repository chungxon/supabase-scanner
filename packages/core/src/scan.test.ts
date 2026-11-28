import { describe, it, expect } from "vitest";
import type { FetchLike } from "./types.js";
import { scanProject } from "./scan.js";

function makeJwt(payload: Record<string, unknown>): string {
  const b64url = (o: unknown) =>
    Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url(payload)}.sig`;
}

interface Route {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

function mockFetch(resolve: (url: string) => Route): FetchLike {
  return async (url) => {
    const r = resolve(url);
    const lower = new Map(
      Object.entries(r.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
    );
    return {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      headers: { get: (name: string) => lower.get(name.toLowerCase()) ?? null },
      text: async () => r.body ?? "",
    };
  };
}

describe("scanProject", () => {
  it("flags a table a public key can read, and stays quiet on an empty one", async () => {
    const token = makeJwt({ role: "anon" });
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/rest/v1/")) {
        return {
          status: 200,
          body: JSON.stringify({ definitions: { users: {}, profiles: {} } }),
        };
      }
      if (url.includes("/rest/v1/users?select=*")) {
        return { status: 206, headers: { "Content-Range": "0-0/1500" } };
      }
      if (url.includes("/rest/v1/profiles?select=*")) {
        return { status: 206, headers: { "Content-Range": "0-0/0" } };
      }
      return { status: 404 };
    });

    const report = await scanProject({
      url: "myproject.supabase.co",
      token,
      fetch: fetchImpl,
    });

    expect(report.baseUrl).toBe("https://myproject.supabase.co");
    expect(report.keyInfo).toEqual({ keyType: "jwt", role: "anon" });
    expect(report.tables).toEqual(["users", "profiles"]);

    const byRule = new Map(report.findings.map((f) => [f.ruleId, f]));
    expect(byRule.get("key.anon")?.severity).toBe("INFO");
    expect(byRule.get("tables.enumerable")?.severity).toBe("LOW");
    expect(byRule.get("rls.public_read")?.severity).toBe("HIGH");
    expect(byRule.get("rls.public_read")?.evidence).toEqual({ rows: 1500 });
    expect(byRule.get("rls.table_empty_or_protected")?.severity).toBe("OK");
    expect(report.overall).toBe("HIGH");
  });

  it("degrades gracefully when REST is unreachable", async () => {
    const fetchImpl: FetchLike = async () => {
      throw new Error("network blocked");
    };
    const report = await scanProject({
      url: "https://x.supabase.co",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    expect(report.tables).toEqual([]);
    const rules = report.findings.map((f) => f.ruleId);
    expect(rules).toContain("key.publishable");
    expect(rules).toContain("tables.rest_unreachable");
  });
});
