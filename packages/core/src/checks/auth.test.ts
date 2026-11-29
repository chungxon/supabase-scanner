import { describe, it, expect } from "vitest";
import type { FetchLike, ScanContext } from "../types.js";
import { checkAuth } from "./auth.js";

interface Route {
  status: number;
  body?: string;
}

function mockFetch(resolve: (url: string) => Route): FetchLike {
  return async (url) => {
    const r = resolve(url);
    return {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      headers: { get: () => null },
      text: async () => r.body ?? "",
    };
  };
}

function ctxWith(fetchImpl: FetchLike, includeSamples = false): ScanContext {
  return {
    baseUrl: "https://x.supabase.co",
    token: "t",
    fetch: fetchImpl,
    timeoutMs: 5000,
    includeSamples,
  };
}

describe("checkAuth", () => {
  it("flags weak sign-up config and an admin endpoint reached by a non-admin key", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/auth/v1/settings")) {
        return {
          status: 200,
          body: JSON.stringify({
            external: { google: true, github: false, email: true },
            mailer_autoconfirm: true,
            phone_autoconfirm: false,
          }),
        };
      }
      if (url.endsWith("/auth/v1/admin/users")) {
        return {
          status: 200,
          body: JSON.stringify({ users: [{ email: "a@example.com" }, { email: "b@example.com" }] }),
        };
      }
      if (url.endsWith("/auth/v1/admin/audit")) {
        return { status: 403 };
      }
      return { status: 404 };
    });

    const findings = await checkAuth(ctxWith(fetchImpl), "anon");
    const byRule = new Map(findings.map((f) => [f.ruleId, f]));

    expect(byRule.get("auth.settings_public")?.severity).toBe("INFO");
    expect(byRule.get("auth.providers")?.evidence?.providers).toEqual(["email", "google"]);
    expect(byRule.get("auth.mailer_autoconfirm")?.severity).toBe("MEDIUM");
    expect(byRule.has("auth.phone_autoconfirm")).toBe(false);
    expect(byRule.get("auth.admin_users_exposed")?.severity).toBe("CRITICAL");
    expect(byRule.get("auth.admin_users_exposed")?.evidence?.users).toBe(2);
    expect(byRule.get("auth.admin_audit_restricted")?.severity).toBe("OK");
  });

  it("treats admin endpoints as expected for a service_role key", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/auth/v1/admin/users")) return { status: 200, body: '{"users":[]}' };
      if (url.endsWith("/auth/v1/admin/audit")) return { status: 200, body: "[]" };
      return { status: 404 };
    });

    const findings = await checkAuth(ctxWith(fetchImpl), "service_role");
    const rules = findings.map((f) => f.ruleId);

    expect(rules).toContain("auth.admin_users_full_key");
    expect(rules).not.toContain("auth.admin_users_exposed");
    expect(findings.find((f) => f.ruleId === "auth.admin_users_full_key")?.severity).toBe("INFO");
  });

  it("includes masked e-mail samples only when includeSamples is on", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/auth/v1/admin/users")) {
        return { status: 200, body: JSON.stringify([{ email: "someone@example.com" }]) };
      }
      return { status: 404 };
    });

    const withSamples = await checkAuth(ctxWith(fetchImpl, true), "anon");
    const hit = withSamples.find((f) => f.ruleId === "auth.admin_users_exposed");
    expect(Array.isArray(hit?.evidence?.sample)).toBe(true);
    expect((hit?.evidence?.sample as string[])[0]).not.toContain("someone@example.com");

    const withoutSamples = await checkAuth(ctxWith(fetchImpl, false), "anon");
    const hit2 = withoutSamples.find((f) => f.ruleId === "auth.admin_users_exposed");
    expect(hit2?.evidence?.sample).toBeUndefined();
  });

  it("does not raise CRITICAL on a 200 with a non-JSON catch-all body", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/auth/v1/admin/users")) {
        return { status: 200, body: "<!doctype html><html>not found</html>" };
      }
      return { status: 404 };
    });

    const findings = await checkAuth(ctxWith(fetchImpl), "anon");
    const rules = findings.map((f) => f.ruleId);
    expect(rules).not.toContain("auth.admin_users_exposed");
    expect(rules).toContain("auth.admin_users_unexpected");
    expect(findings.find((f) => f.ruleId === "auth.admin_users_unexpected")?.severity).toBe("INFO");
  });

  it("does not flag autoconfirm when sign-ups are disabled", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url.endsWith("/auth/v1/settings")) {
        return {
          status: 200,
          body: JSON.stringify({ disable_signup: true, mailer_autoconfirm: true }),
        };
      }
      return { status: 404 };
    });

    const findings = await checkAuth(ctxWith(fetchImpl), "anon");
    expect(findings.map((f) => f.ruleId)).not.toContain("auth.mailer_autoconfirm");
  });

  it("degrades to INFO when auth endpoints are unreachable", async () => {
    const findings = await checkAuth(
      ctxWith(async () => {
        throw new Error("network blocked");
      }),
      "anon",
    );
    const rules = findings.map((f) => f.ruleId);
    expect(rules).toContain("auth.settings_unreachable");
    expect(rules).toContain("auth.admin_users_unreachable");
  });
});
