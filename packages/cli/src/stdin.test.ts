import { describe, it, expect } from "vitest";
import { PassThrough } from "node:stream";
import { readKeyFromStream } from "./stdin.js";

describe("readKeyFromStream", () => {
  it("returns the piped text when the stream ends", async () => {
    const s = new PassThrough();
    const p = readKeyFromStream(s, 1000);
    s.end("sb_publishable_abc");
    expect(await p).toBe("sb_publishable_abc");
  });

  it("returns at the first newline even if the pipe stays open", async () => {
    const s = new PassThrough();
    const p = readKeyFromStream(s, 1000);
    s.write("sb_publishable_abc\n");
    // Never ended: must not hang.
    expect(await p).toBe("sb_publishable_abc");
  });

  it("keeps only the first line when more arrives in the same chunk", async () => {
    const s = new PassThrough();
    const p = readKeyFromStream(s, 1000);
    s.write("sb_publishable_abc\r\nsomething else\n");
    expect(await p).toBe("sb_publishable_abc");
  });

  it("gives up with null when nothing arrives in time", async () => {
    const s = new PassThrough();
    const started = Date.now();
    expect(await readKeyFromStream(s, 30)).toBeNull();
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("keeps a partial key that arrived before the timeout", async () => {
    const s = new PassThrough();
    const p = readKeyFromStream(s, 30);
    s.write("sb_publishable_abc");
    expect(await p).toBe("sb_publishable_abc");
  });

  it("returns null on a stream error", async () => {
    const s = new PassThrough();
    const p = readKeyFromStream(s, 1000);
    s.destroy(new Error("boom"));
    expect(await p).toBeNull();
  });
});
