import { describe, it, expect } from "vitest";
import { parseArgs } from "./args.js";

describe("parseArgs", () => {
  it("reads the url, flags and a comma list of tables", () => {
    const a = parseArgs(
      ["https://x.supabase.co", "--json", "--tables", "a, b", "--tables", "c"],
      true,
    );
    expect(a.url).toBe("https://x.supabase.co");
    expect(a.json).toBe(true);
    expect(a.color).toBe(true);
    expect(a.tables).toEqual(["a", "b", "c"]);
    expect(a.badOption).toBeUndefined();
  });

  it("flags a second positional as a stray key", () => {
    expect(parseArgs(["https://x.supabase.co", "eyJ..."], false).strayKey).toBe(true);
  });

  it("reports an unknown option instead of treating it as a key", () => {
    const a = parseArgs(["https://x.supabase.co", "--jsno"], false);
    expect(a.badOption).toBe("--jsno");
    expect(a.strayKey).toBe(false);
  });

  it("takes --opt=value", () => {
    const a = parseArgs(["u", "--tables=a,b", "--timeout=5000"], false);
    expect(a.tables).toEqual(["a", "b"]);
    expect(a.timeoutMs).toBe(5000);
    expect(parseArgs(["u", "--json=1"], false).badOption).toBe("--json=1");
    expect(parseArgs(["u", "--timeout=abc"], false).badOption).toBe("--timeout");
  });

  it("reports an option missing its value", () => {
    expect(parseArgs(["u", "--tables"], false).badOption).toBe("--tables");
    const a = parseArgs(["u", "--timeout", "--json"], false);
    expect(a.badOption).toBe("--timeout");
    expect(a.json).toBe(true);
  });

  it("reads --version and -v without a url", () => {
    expect(parseArgs(["--version"], false).version).toBe(true);
    expect(parseArgs(["-v"], false).version).toBe(true);
    expect(parseArgs(["u"], false).version).toBe(false);
  });
});
