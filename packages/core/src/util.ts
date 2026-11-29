/** Small shared helpers. */

/** Ensure a URL has a scheme and no trailing slash. */
export function normalizeUrl(url: string): string {
  let u = url.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  return u;
}

/**
 * Parse the total row count from a PostgREST `Content-Range` header.
 * Values look like `0-0/1234`, or a star before the slash for an unsatisfiable
 * range. A star as the total part means the count is unknown.
 * Returns the total, or null when unknown or malformed.
 */
export function parseContentRangeCount(value: string | null): number | null {
  if (!value || !value.includes("/")) return null;
  const total = value.slice(value.lastIndexOf("/") + 1).trim();
  if (total === "*" || !/^\d+$/.test(total)) return null;
  return Number.parseInt(total, 10);
}
