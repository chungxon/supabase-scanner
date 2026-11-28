import { describe, it, expect } from "vitest";
import { classifyApiKey, decodeJwtPayload } from "./keys.js";

function makeJwt(payload: Record<string, unknown>): string {
  const b64url = (o: unknown) =>
    Buffer.from(JSON.stringify(o))
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  return `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url(payload)}.sig`;
}

describe("classifyApiKey", () => {
  it("recognizes new secret keys as full access", () => {
    expect(classifyApiKey("sb_secret_abc123")).toEqual({
      keyType: "new",
      role: "service_role",
    });
  });

  it("recognizes new publishable keys as public", () => {
    expect(classifyApiKey("sb_publishable_abc123")).toEqual({
      keyType: "new",
      role: "anon",
    });
  });

  it("reads the role from a legacy JWT", () => {
    expect(classifyApiKey(makeJwt({ role: "anon" }))).toEqual({
      keyType: "jwt",
      role: "anon",
    });
    expect(classifyApiKey(makeJwt({ role: "service_role" }))).toEqual({
      keyType: "jwt",
      role: "service_role",
    });
  });

  it("trims surrounding whitespace", () => {
    expect(classifyApiKey("  sb_secret_abc  \n").keyType).toBe("new");
  });

  it("falls back to unknown for non-keys", () => {
    expect(classifyApiKey("not-a-key")).toEqual({
      keyType: "unknown",
      role: "unknown",
    });
  });
});

describe("decodeJwtPayload", () => {
  it("returns the payload object", () => {
    expect(decodeJwtPayload(makeJwt({ role: "anon", sub: "u1" }))).toMatchObject({
      role: "anon",
      sub: "u1",
    });
  });

  it("rejects a non-object (array) payload", () => {
    const b64url = (o: unknown) =>
      Buffer.from(JSON.stringify(o)).toString("base64url");
    expect(decodeJwtPayload(`a.${b64url([1, 2])}.c`)).toBeNull();
  });

  it("rejects tokens without three parts", () => {
    expect(decodeJwtPayload("a.b")).toBeNull();
  });
});
