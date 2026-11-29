import type { Readable } from "node:stream";

/** How long to wait for a piped key before giving up. */
export const STDIN_WAIT_MS = 5000;

/**
 * Reads a key piped on stdin without hanging on a pipe that never closes
 * (some CI runners, a slow or stuck producer). Stops at the first newline (a
 * key is one line), when the stream ends, or when `waitMs` passes, and
 * resolves with the first line. Resolves null when nothing arrived.
 */
export function readKeyFromStream(
  stream: Readable,
  waitMs: number = STDIN_WAIT_MS,
): Promise<string | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    const text = () => Buffer.concat(chunks).toString("utf8");

    const finish = () => {
      clearTimeout(timer);
      stream.off("data", onData);
      stream.off("end", finish);
      stream.off("error", finish);
      stream.pause();
      const value = text().split(/\r?\n/, 1)[0] ?? "";
      resolve(value === "" ? null : value);
    };
    const onData = (chunk: Buffer | string) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      if (text().includes("\n")) finish();
    };

    const timer = setTimeout(finish, waitMs);
    stream.on("data", onData);
    stream.once("end", finish);
    stream.once("error", finish);
  });
}
