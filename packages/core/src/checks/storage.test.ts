import { describe, it, expect } from "vitest";
import type { FetchLike, ScanContext } from "../types.js";
import { checkStorage } from "./storage.js";

interface Route {
  status: number;
  body?: string;
}

function mockFetch(resolve: (url: string, init?: { method?: string }) => Route): FetchLike {
  return async (url, init) => {
    const r = resolve(url, init);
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

const bucketUrl = "https://x.supabase.co/storage/v1/bucket";

describe("checkStorage", () => {
  it("flags bucket listing, a public bucket, and readable objects for a public key", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url === bucketUrl) {
        return {
          status: 200,
          body: JSON.stringify([
            { name: "avatars", public: true },
            { name: "private", public: false },
          ]),
        };
      }
      if (url.includes("/object/list/avatars")) {
        return { status: 200, body: JSON.stringify([{ name: "a.png" }]) };
      }
      if (url.includes("/object/list/private")) {
        return { status: 200, body: JSON.stringify([{ name: "secret.pdf" }, { name: "x.csv" }]) };
      }
      return { status: 404 };
    });

    const findings = await checkStorage(ctxWith(fetchImpl), "anon");
    const byRule = new Map(findings.map((f) => [f.ruleId, f]));

    expect(byRule.get("storage.bucket_list_public")?.severity).toBe("HIGH");
    expect(byRule.get("storage.public_bucket")?.severity).toBe("LOW");
    // Objects readable: public bucket is MEDIUM, non-public bucket is HIGH.
    const objectFindings = findings.filter((f) => f.ruleId === "storage.objects_readable");
    const sevByBucket = new Map(
      objectFindings.map((f) => [f.evidence?.bucket, f.severity]),
    );
    expect(sevByBucket.get("avatars")).toBe("MEDIUM");
    expect(sevByBucket.get("private")).toBe("HIGH");
    expect(objectFindings.find((f) => f.evidence?.bucket === "private")?.evidence?.objects).toBe(2);
  });

  it("stays informational for a service_role key and does not probe objects", async () => {
    let probed = false;
    const fetchImpl = mockFetch((url) => {
      if (url === bucketUrl) {
        return { status: 200, body: JSON.stringify([{ name: "avatars", public: false }]) };
      }
      if (url.includes("/object/list/")) {
        probed = true;
        return { status: 200, body: JSON.stringify([{ name: "a.png" }]) };
      }
      return { status: 404 };
    });

    const findings = await checkStorage(ctxWith(fetchImpl), "service_role");
    const rules = findings.map((f) => f.ruleId);

    expect(rules).toContain("storage.bucket_list");
    expect(rules).not.toContain("storage.objects_readable");
    expect(probed).toBe(false);
  });

  it("reports OK when the key is rejected, and INFO when unreachable", async () => {
    const rejected = await checkStorage(
      ctxWith(mockFetch(() => ({ status: 401 }))),
      "anon",
    );
    expect(rejected.map((f) => f.ruleId)).toEqual(["storage.restricted"]);

    const unreachable = await checkStorage(
      ctxWith(async () => {
        throw new Error("CORS blocked");
      }),
      "anon",
    );
    expect(unreachable[0]?.ruleId).toBe("storage.unreachable");
    expect(unreachable[0]?.severity).toBe("INFO");
  });

  it("does not throw on a null or primitive bucket entry", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url === bucketUrl) {
        return { status: 200, body: JSON.stringify([null, "oops", { name: "real", public: false }]) };
      }
      if (url.includes("/object/list/real")) {
        return { status: 200, body: JSON.stringify([{ name: "a.txt" }]) };
      }
      return { status: 404 };
    });

    const findings = await checkStorage(ctxWith(fetchImpl), "anon");
    // Only the one well-formed bucket counts; no crash on null/primitive.
    expect(findings.find((f) => f.ruleId === "storage.bucket_list_public")?.evidence?.buckets).toBe(1);
    expect(findings.find((f) => f.ruleId === "storage.objects_readable")?.evidence?.bucket).toBe("real");
  });

  it("includes masked object samples only when includeSamples is on", async () => {
    const fetchImpl = mockFetch((url) => {
      if (url === bucketUrl) {
        return { status: 200, body: JSON.stringify([{ name: "private", public: false }]) };
      }
      if (url.includes("/object/list/private")) {
        return { status: 200, body: JSON.stringify([{ name: "secret.pdf" }]) };
      }
      return { status: 404 };
    });

    const withSamples = await checkStorage(ctxWith(fetchImpl, true), "anon");
    const hit = withSamples.find((f) => f.ruleId === "storage.objects_readable");
    expect(Array.isArray(hit?.evidence?.sample)).toBe(true);

    const withoutSamples = await checkStorage(ctxWith(fetchImpl, false), "anon");
    const hit2 = withoutSamples.find((f) => f.ruleId === "storage.objects_readable");
    expect(hit2?.evidence?.sample).toBeUndefined();
  });
});
