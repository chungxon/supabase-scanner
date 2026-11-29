/**
 * Which project the MCP server may scan. The key comes from this server's
 * environment and may be a full-access one, so the target must too: a URL
 * taken only from the tool call would let an agent (or a prompt injected
 * into it) send the key to any host.
 */

import { normalizeUrl } from "@supabase-scanner/core";

export const URL_ENV = "SUPABASE_SCAN_URL";

function origin(url: string): string | undefined {
  // normalizeUrl puts https:// in front of any other scheme ("ftp://x"
  // would become host "ftp"), so refuse those first.
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(url.trim())?.[1];
  if (scheme !== undefined && !/^https?$/i.test(scheme)) {
    return undefined;
  }
  try {
    const u = new URL(normalizeUrl(url));
    return u.protocol === "https:" || u.protocol === "http:"
      ? u.origin
      : undefined;
  } catch {
    return undefined;
  }
}

/** The origin to scan, or why the call is refused. */
export function resolveTarget(
  envUrl: string | undefined,
  argUrl: string | undefined,
): { url: string } | { error: string } {
  const allowed = envUrl?.trim() ? origin(envUrl) : undefined;
  if (!allowed) {
    return {
      error: `No project URL configured. Set ${URL_ENV} in this MCP server's environment.`,
    };
  }
  if (argUrl?.trim() && origin(argUrl) !== allowed) {
    return { error: `This server only scans ${allowed} (set by ${URL_ENV}).` };
  }
  return { url: allowed };
}
