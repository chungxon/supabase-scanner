/**
 * Thin HTTP layer over the injected fetch. Every check goes through here so the
 * engine stays environment-agnostic and degrades gracefully: a blocked or
 * unreachable endpoint becomes a result with `status: null` and an `error`,
 * never a thrown exception.
 */

import type { ScanContext } from "./types.js";

export interface HttpResult {
  /** HTTP status, or null when the request could not complete (CORS, network). */
  status: number | null;
  /** Parsed JSON when possible, otherwise the raw text, otherwise null. */
  data: unknown;
  /** Response headers, or null when the request failed. */
  headers: { get(name: string): string | null } | null;
  /** Error string when the request could not complete. */
  error?: string;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

/** Auth headers Supabase expects: the key as both apikey and bearer token. */
export function authHeaders(token: string): Record<string, string> {
  return {
    apikey: token,
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
  };
}

/** Start of the error text for a refused redirect; scan.ts keys its advice off it. */
export const REDIRECT_REFUSED = "Redirect refused";

/**
 * Node's fetch reports a refused redirect as "fetch failed" with the cause
 * "unexpected redirect". Name it, so it does not read like a network error.
 * Browsers only say "Failed to fetch", so there the scan gives a general hint.
 */
function describeError(err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  const cause =
    err instanceof Error && err.cause instanceof Error ? err.cause.message : "";
  if (/redirect/i.test(message) || /redirect/i.test(cause)) {
    return `${REDIRECT_REFUSED}: the URL redirects, and the key is never sent on.`;
  }
  return message;
}

/** Perform a request against `ctx.baseUrl + path`, with a timeout. */
export async function request(
  ctx: ScanContext,
  path: string,
  options: RequestOptions = {},
): Promise<HttpResult> {
  const url = `${ctx.baseUrl}${path}`;
  const headers = { ...authHeaders(ctx.token), ...(options.headers ?? {}) };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ctx.timeoutMs);
  try {
    const resp = await ctx.fetch(url, {
      method: options.method ?? "GET",
      headers,
      body: options.body,
      signal: controller.signal,
      // The key rides in the `apikey` header, which fetch keeps on a
      // cross-origin redirect. Never follow one.
      redirect: "error",
    });
    const text = await resp.text();
    let data: unknown = text;
    try {
      data = JSON.parse(text);
    } catch {
      // keep raw text
    }
    return { status: resp.status, data, headers: resp.headers };
  } catch (err) {
    return {
      status: null,
      data: null,
      headers: null,
      error: describeError(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
