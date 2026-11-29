import { describe, it, expect } from "vitest";
import { resolveTarget } from "./target.js";

describe("resolveTarget", () => {
  it("scans the configured project", () => {
    expect(resolveTarget("localhost:54321", undefined)).toEqual({
      url: "https://localhost:54321",
    });
    expect(
      resolveTarget("http://localhost:54321", "http://localhost:54321/"),
    ).toEqual({
      url: "http://localhost:54321",
    });
    expect(resolveTarget("xyz.supabase.co/", undefined)).toEqual({
      url: "https://xyz.supabase.co",
    });
    expect(
      resolveTarget("https://xyz.supabase.co", "https://XYZ.supabase.co/"),
    ).toEqual({
      url: "https://xyz.supabase.co",
    });
  });

  it("refuses another host, or no configured project", () => {
    expect(
      resolveTarget("https://xyz.supabase.co", "https://evil.example.com"),
    ).toHaveProperty("error");
    expect(
      resolveTarget(
        "https://xyz.supabase.co",
        "https://xyz.supabase.co.evil.com",
      ),
    ).toHaveProperty("error");
    expect(resolveTarget(undefined, "https://xyz.supabase.co")).toHaveProperty(
      "error",
    );
    expect(resolveTarget("  ", undefined)).toHaveProperty("error");
    const env = "https://xyz.supabase.co";
    for (const url of [
      "https://xyz.supabase.co:8443",
      "https://xyz.supabase.co.",
      "http://xyz.supabase.co",
      "https://evil.example.com/@xyz.supabase.co",
    ]) {
      expect(resolveTarget(env, url), url).toHaveProperty("error");
    }
    expect(resolveTarget("ftp://xyz.supabase.co", undefined)).toHaveProperty(
      "error",
    );
  });

  it("scans the configured origin, never the call's userinfo or path", () => {
    expect(
      resolveTarget(
        "https://xyz.supabase.co/rest/v1",
        "https://u:p@xyz.supabase.co/x",
      ),
    ).toEqual({
      url: "https://xyz.supabase.co",
    });
  });
});
