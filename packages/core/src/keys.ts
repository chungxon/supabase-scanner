/**
 * Supabase API key classification and JWT decoding.
 *
 * Supabase issues both legacy JWT keys (anon / service_role) and the newer
 * non-JWT keys (`sb_publishable_...` / `sb_secret_...`). This module recognizes
 * both without any network call or signature verification.
 */

export type KeyType = "jwt" | "new" | "unknown";

export interface KeyInfo {
  keyType: KeyType;
  /** Effective privilege: "service_role", "anon", "authenticated", or other. */
  role: string;
}

/** Decode a base64url string to UTF-8, working in both Node and the browser. */
function base64UrlToString(b64url: string): string {
  const padLen = b64url.length % 4;
  const pad = padLen === 0 ? "" : "=".repeat(4 - padLen);
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const binary = atob(b64);
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

/**
 * Decode a JWT payload without verifying the signature. Returns the payload
 * object, or null if the token is not a well-formed JWT with an object payload.
 */
export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const payloadPart = parts[1];
  if (!payloadPart) return null;
  try {
    const parsed: unknown = JSON.parse(base64UrlToString(payloadPart));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/** Decode a JWT header without verifying the signature. */
export function decodeJwtHeader(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  const headerPart = parts[0];
  if (!headerPart) return null;
  try {
    const parsed: unknown = JSON.parse(base64UrlToString(headerPart));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Classify an API key into its type and effective role.
 *
 * - `sb_secret_...`      -> new key, equivalent to service_role (full access).
 * - `sb_publishable_...` -> new key, equivalent to anon (public).
 * - legacy JWT           -> role taken from the payload.
 * - anything else        -> unknown.
 */
export function classifyApiKey(token: string): KeyInfo {
  const t = token.trim();
  if (t.startsWith("sb_secret_")) return { keyType: "new", role: "service_role" };
  if (t.startsWith("sb_publishable_")) return { keyType: "new", role: "anon" };

  const payload = decodeJwtPayload(t);
  if (payload) {
    const role = typeof payload.role === "string" ? payload.role : "unknown";
    return { keyType: "jwt", role };
  }
  return { keyType: "unknown", role: "unknown" };
}

/**
 * Whether a role is a public/limited one that should not reach protected data.
 * The single source of truth for severity gating across the checks: a key that
 * is NOT public (service_role or an elevated role) can read broadly by design,
 * so the same access is a finding for a public key and expected for the rest.
 */
export function isPublicRole(role: string): boolean {
  return role === "anon" || role === "authenticated" || role === "unknown";
}
