import { describe, it, expect } from "vitest";
import { analyzeKey } from "./analyzeKey.js";

function makeJwt(payload: Record<string, unknown>): string {
  const b64url = (o: unknown) =>
    Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url(payload)}.sig`;
}

const tenYears = Date.now() / 1000 + 3653 * 86_400;
const rules = (token: string) =>
  analyzeKey(token).map((f) => [f.ruleId, f.severity]);

describe("analyzeKey", () => {
  it("does not flag a legacy anon key's expiry", () => {
    expect(rules(makeJwt({ role: "anon", exp: tenYears }))).toEqual([
      ["key.anon", "INFO"],
    ]);
    expect(rules(makeJwt({ role: "anon" }))).toEqual([["key.anon", "INFO"]]);
  });

  it("keeps a full-access key INFO: it says nothing about the project", () => {
    expect(rules("sb_secret_abc123")).toEqual([["key.secret_exposed", "INFO"]]);
    const hour = Date.now() / 1000 + 3600;
    expect(rules(makeJwt({ role: "service_role", exp: hour }))).toEqual([
      ["key.service_role_exposed", "INFO"],
    ]);
  });

  it("flags a privileged token that never or barely expires", () => {
    expect(rules(makeJwt({ role: "authenticated" }))).toContainEqual([
      "key.no_expiry",
      "HIGH",
    ]);
    expect(
      rules(makeJwt({ role: "service_role", exp: tenYears + 86_400 })),
    ).toContainEqual(["key.long_expiry", "HIGH"]);
  });
});
