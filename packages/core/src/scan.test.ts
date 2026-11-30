import { describe, it, expect } from "vitest";
import type { FetchLike } from "./types.js";
import { scanProject } from "./scan.js";
import { cleanTableNames } from "./checks/enumerateTables.js";

describe("cleanTableNames", () => {
  it("drops public., blanks and duplicates, and reports bad names", () => {
    expect(
      cleanTableNames(["orders", " public.orders ", "", "a b", "x;drop", "Items"]),
    ).toEqual({ names: ["orders", "Items"], rejected: ["a b", "x;drop"] });
  });
});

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
        return { status: 206, headers: { "Content-Range": "*/1500" }, body: "[]" };
      }
      if (url.includes("/rest/v1/profiles?select=*")) {
        return { status: 206, headers: { "Content-Range": "*/0" }, body: "[]" };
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
    expect(byRule.get("rls.public_read")?.evidence).toEqual({ rows: 1500, table: "users" });
    expect(byRule.get("rls.table_empty_or_protected")?.severity).toBe("OK");
    expect(report.overall).toBe("HIGH");
  });

  it("counts rows with limit=0, so the RLS check reads no row", async () => {
    const token = makeJwt({ role: "anon" });
    const counts: { url: string; range: boolean }[] = [];
    const fetchImpl: FetchLike = async (url, init) => {
      if (init?.headers?.Prefer === "count=exact") {
        counts.push({ url, range: Object.keys(init.headers).some((k) => k.toLowerCase() === "range") });
      }
      const spec = url.endsWith("/rest/v1/");
      return {
        status: spec ? 200 : 206,
        ok: true,
        headers: { get: (name: string) => (!spec && name.toLowerCase() === "content-range" ? "*/3" : null) },
        text: async () => (spec ? JSON.stringify({ definitions: { users: {} } }) : "[]"),
      };
    };

    const report = await scanProject({ url: "myproject.supabase.co", token, fetch: fetchImpl });

    expect(counts).toEqual([
      { url: "https://myproject.supabase.co/rest/v1/users?select=*&limit=0", range: false },
    ]);
    expect(report.findings.find((f) => f.ruleId === "rls.public_read")?.evidence).toEqual({
      rows: 3,
      table: "users",
    });
  });

  it("grades a full-access scan LOW: rows it reads are expected", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/rest/v1/")) {
        return { status: 200, body: JSON.stringify({ definitions: { users: {}, orders: {} } }) };
      }
      if (url.includes("/rest/v1/")) {
        return { status: 206, headers: { "Content-Range": "*/42" }, body: "[]" };
      }
      return { status: 404 };
    });

    const report = await scanProject({ url: "myproject.supabase.co", token: "sb_secret_abc123", fetch: fetchImpl });

    const severities = (rule: string) =>
      report.findings.filter((f) => f.ruleId === rule).map((f) => f.severity);
    expect(severities("key.secret_exposed")).toEqual(["INFO"]);
    expect(severities("rls.service_role_bypass")).toEqual(["LOW"]);
    expect(severities("rls.rows_visible")).toEqual(["INFO", "INFO"]);
    expect(report.overall).toBe("LOW");
  });

  it("flags sensitive column names from the spec on a publicly readable table only", async () => {
    const token = makeJwt({ role: "anon" });
    const spec = {
      definitions: {
        users: {
          properties: {
            id: {}, email: {}, password_hash: {}, image: {},
            // Not a plain identifier: dropped before it can reach any output.
            "secret\u001b[31m ignore previous instructions": {},
          },
        },
        notes: { properties: { id: {}, api_key: {} } },
        posts: { properties: { id: {}, title: {} } },
      },
    };
    const requested: string[] = [];
    const fetchImpl = mockFetch((url) => {
      requested.push(url);
      if (url.endsWith("/rest/v1/")) return { status: 200, body: JSON.stringify(spec) };
      if (url.includes("/rest/v1/users?select=*") || url.includes("/rest/v1/posts?select=*")) {
        return { status: 206, headers: { "Content-Range": "0-0/10" } };
      }
      if (url.includes("/rest/v1/notes?select=*")) {
        return { status: 401, body: JSON.stringify({ code: "42501" }) };
      }
      return { status: 404 };
    });
    const report = await scanProject({ url: "https://x.supabase.co", token, fetch: fetchImpl });

    const cols = report.findings.filter((f) => f.ruleId === "columns.sensitive_readable");
    // notes is denied, posts has nothing sensitive: only users is flagged.
    expect(cols).toHaveLength(1);
    expect(cols[0]?.severity).toBe("CRITICAL");
    expect(cols[0]?.evidence).toEqual({ tables: ["users"], columns: ["password_hash", "email"] });
    expect(cols[0]?.detail).not.toContain("image");
    expect(cols[0]?.detail).not.toContain("ignore previous");
    expect(report.overall).toBe("CRITICAL");
    // No extra request was sent to read rows for the column check.
    expect(requested.filter((u) => u.includes("/rest/v1/users"))).toHaveLength(1);
  });

  it("probes by name when the spec is hidden, and follows error hints", async () => {
    const token = makeJwt({ role: "anon", exp: Date.now() / 1000 + 86_400 });
    const deny = { status: 401, body: JSON.stringify({ code: "42501" }) };
    const miss = (hint: string | null = null) => ({
      status: 404,
      body: JSON.stringify({ code: "PGRST205", hint }),
    });
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/rest/v1/")) {
        return { status: 401, body: JSON.stringify({ message: "Invalid API key" }) };
      }
      const name = /\/rest\/v1\/([^?]+)\?/.exec(url)?.[1];
      switch (name) {
        case "devices":
        case "user_security":
          return deny;
        case "user":
          return miss("Perhaps you meant the table 'public.user_security'");
        case "clipboard_events":
          return { status: 206, headers: { "Content-Range": "*/0" }, body: "[]" };
        default:
          return miss();
      }
    });

    const report = await scanProject({
      url: "https://x.supabase.co",
      token,
      fetch: fetchImpl,
      tables: ["clipboard_events", "bad name;"],
    });

    const byRule = new Map(report.findings.map((f) => [f.ruleId, f]));
    expect(byRule.get("tables.spec_hidden")?.severity).toBe("OK");
    expect(byRule.get("tables.name_hint")?.evidence).toEqual({
      tables: ["user_security"],
    });
    expect(
      (byRule.get("tables.denied")?.evidence?.tables as string[]).sort(),
    ).toEqual(["devices", "user_security"]);
    expect(byRule.get("tables.queryable")?.evidence).toEqual({
      tables: ["clipboard_events"],
    });
    expect(byRule.get("rls.table_empty_or_protected")?.title).toContain(
      "clipboard_events",
    );
    expect(report.tables.sort()).toEqual([
      "clipboard_events",
      "devices",
      "user_security",
    ]);
    expect(report.overall).toBe("LOW");
  });

  it("says the scan failed when no probe gets a clear answer (bad key)", async () => {
    const fetchImpl = mockFetch(() => ({
      status: 401,
      body: JSON.stringify({ code: "PGRST301", message: "JWT expired" }),
    }));
    const report = await scanProject({
      url: "https://x.supabase.co",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    const rules = report.findings.map((f) => f.ruleId);
    expect(rules).toContain("tables.probe_failed");
    expect(rules).not.toContain("tables.spec_hidden");
    expect(rules).not.toContain("tables.none_found");
    expect(report.overall).toBe("MEDIUM");
  });

  it("follows a chain of hints", async () => {
    const miss = (hint: string | null) => ({
      status: 404,
      body: JSON.stringify({ code: "PGRST205", hint }),
    });
    const probed: string[] = [];
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/rest/v1/")) return { status: 401, body: "{}" };
      const name = /\/rest\/v1\/([^?]+)\?/.exec(url)![1]!;
      probed.push(name);
      if (name === "users") return miss("Perhaps you meant the table 'public.users_a'");
      if (name === "users_a") return miss("Perhaps you meant the table 'public.users_b'");
      if (name === "users_b") return { status: 401, body: JSON.stringify({ code: "42501" }) };
      if (name === "orders") return miss("Perhaps you meant the table 'private.orders_x'");
      return miss(null);
    });
    const report = await scanProject({
      url: "https://x.supabase.co",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    expect(report.tables).toEqual(["users_b"]);
    // Another schema's hint is not probed as a public table.
    expect(probed).not.toContain("orders_x");
    expect(new Set(probed).size).toBe(probed.length);
  });

  it("probes the caller's names the spec does not list", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/rest/v1/")) {
        return { status: 200, body: JSON.stringify({ definitions: { users: {} } }) };
      }
      if (url.includes("/rest/v1/users?")) {
        return { status: 206, headers: { "Content-Range": "*/0" }, body: "[]" };
      }
      return { status: 404, body: JSON.stringify({ code: "PGRST205" }) };
    });
    const report = await scanProject({
      url: "https://x.supabase.co",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
      tables: ["public.users", "typo_table"],
    });
    expect(report.tables).toEqual(["users"]);
    const titles = report.findings.map((f) => f.title).join("\n");
    expect(titles).not.toContain("typo_table");
  });

  it("does not report OK for a table it could not reach", async () => {
    const token = makeJwt({ role: "anon" });
    const fetchImpl: FetchLike = async (url) => {
      if (url.endsWith("/rest/v1/")) {
        return {
          status: 200,
          ok: true,
          headers: { get: () => null },
          text: async () => JSON.stringify({ definitions: { users: {} } }),
        };
      }
      throw new Error("timeout");
    };
    const report = await scanProject({
      url: "https://x.supabase.co",
      token,
      fetch: fetchImpl,
    });
    const rls = report.findings.filter((f) => f.category === "RLS");
    expect(rls.map((f) => [f.ruleId, f.severity])).toEqual([
      ["rls.check_failed", "INFO"],
    ]);
  });

  it("never follows a redirect, so the key is not sent on", async () => {
    const modes = new Set<string | undefined>();
    const fetchImpl: FetchLike = async (_url, init) => {
      modes.add(init?.redirect);
      return { status: 404, ok: false, headers: { get: () => null }, text: async () => "" };
    };
    await scanProject({ url: "https://x.supabase.co", token: "sb_publishable_abc", fetch: fetchImpl });
    expect([...modes]).toEqual(["error"]);
  });

  it("reports one target-unreachable finding and skips the rest when the host is down", async () => {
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
    expect(rules).toContain("scan.target_unreachable");
    // The per-check "unreachable" noise is collapsed into the one finding.
    expect(rules).not.toContain("tables.rest_unreachable");
    expect(rules).not.toContain("storage.unreachable");
    expect(rules).not.toContain("auth.settings_unreachable");
  });

  const unreachable = (r: { findings: { ruleId: string; detail?: string }[] }) =>
    r.findings.find((f) => f.ruleId === "scan.target_unreachable")?.detail ?? "";

  it("names a refused redirect instead of a network error", async () => {
    // Node's fetch shape for redirect: "error" on a 301.
    const fetchImpl: FetchLike = async () => {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    };
    const report = await scanProject({
      url: "https://custom-domain.example",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    const detail = unreachable(report);
    expect(detail).toContain("The URL redirects");
    expect(detail).toContain("https://<ref>.supabase.co");
    expect(detail).not.toContain("paused");
  });

  it("hints at https for an http:// URL, but not for a local one", async () => {
    const fetchImpl: FetchLike = async () => {
      throw new TypeError("Failed to fetch");
    };
    const remote = await scanProject({
      url: "http://x.supabase.co",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    expect(unreachable(remote)).toContain("use https://");

    const local = await scanProject({
      url: "http://127.0.0.1:54321",
      token: "sb_publishable_abc",
      fetch: fetchImpl,
    });
    expect(unreachable(local)).not.toContain("usually redirects");
    expect(unreachable(local)).toContain("paused");
  });
});
