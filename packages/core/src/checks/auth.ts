/**
 * Auth check. Reads the public `/auth/v1/settings` endpoint for weak sign-up
 * config, then probes the admin endpoints that require service_role.
 *
 * Severity depends on the key under test. The settings endpoint is public by
 * design, so reaching it is INFO; the content (auto-confirm off) is what can be
 * MEDIUM. An admin endpoint reached with a full-access key is expected (INFO);
 * reached with a public/limited key it is a CRITICAL misconfiguration.
 */

import type { Finding, ScanContext } from "../types.js";
import { request } from "../http.js";
import { maskValue } from "../mask.js";
import { isPublicRole } from "../keys.js";

/** Enabled external providers, from the nested `external` object or legacy `external_*` keys. */
function enabledProviders(data: Record<string, unknown>): string[] {
  const out = new Set<string>();

  const external = data.external;
  if (external && typeof external === "object") {
    for (const [name, val] of Object.entries(external as Record<string, unknown>)) {
      if (val === true) out.add(name);
      else if (val && typeof val === "object" && (val as Record<string, unknown>).enabled === true) {
        out.add(name);
      }
    }
  }

  for (const [key, val] of Object.entries(data)) {
    if (
      key.startsWith("external_") &&
      val &&
      typeof val === "object" &&
      (val as Record<string, unknown>).enabled === true
    ) {
      out.add(key.slice("external_".length));
    }
  }

  return [...out].sort();
}

/** Number of users in an admin/users response, whether an array or `{ users: [] }`; null if unrecognized. */
function userCount(data: unknown): number | null {
  if (Array.isArray(data)) return data.length;
  if (data && typeof data === "object") {
    const users = (data as Record<string, unknown>).users;
    if (Array.isArray(users)) return users.length;
  }
  return null;
}

/** Masked e-mail samples from an admin/users response, for includeSamples. */
function maskedEmails(data: unknown): string[] {
  const users = Array.isArray(data)
    ? data
    : data && typeof data === "object" && Array.isArray((data as Record<string, unknown>).users)
      ? ((data as Record<string, unknown>).users as unknown[])
      : [];
  const out: string[] = [];
  for (const u of users.slice(0, 5)) {
    if (u && typeof u === "object") {
      const email = (u as Record<string, unknown>).email;
      if (typeof email === "string" && email) out.push(maskValue(email, "HIGH"));
    }
  }
  return out;
}

interface AdminEndpoint {
  path: string;
  name: string;
  id: string;
  /** Count + evidence for a recognized body, or null when the 200 body is not the expected shape. */
  extract: (data: unknown, includeSamples: boolean) => Record<string, unknown> | null;
}

const ADMIN_ENDPOINTS: AdminEndpoint[] = [
  {
    path: "/auth/v1/admin/users",
    name: "user list",
    id: "users",
    extract: (data, includeSamples) => {
      const count = userCount(data);
      if (count === null) return null;
      const evidence: Record<string, unknown> = { users: count };
      if (includeSamples) {
        const sample = maskedEmails(data);
        if (sample.length > 0) evidence.sample = sample;
      }
      return evidence;
    },
  },
  {
    path: "/auth/v1/admin/audit",
    name: "audit log",
    id: "audit",
    extract: (data) => (Array.isArray(data) ? { entries: data.length } : null),
  },
];

export async function checkAuth(
  ctx: ScanContext,
  role: string,
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const fullAccess = !isPublicRole(role);

  // 1. Public settings endpoint (anon can read it by design).
  const settings = await request(ctx, "/auth/v1/settings");
  if (settings.status === 200 && settings.data && typeof settings.data === "object") {
    const data = settings.data as Record<string, unknown>;

    findings.push({
      ruleId: "auth.settings_public",
      severity: "INFO",
      category: "Auth",
      title: "Auth settings are publicly readable (expected)",
    });

    const providers = enabledProviders(data);
    if (providers.length > 0) {
      findings.push({
        ruleId: "auth.providers",
        severity: "INFO",
        category: "Auth",
        title: `Enabled auth providers: ${providers.join(", ")}`,
        evidence: { providers },
      });
    }

    // Auto-confirm only matters when sign-ups are actually open.
    const signupOpen = data.disable_signup !== true;
    if (signupOpen && (data.mailer_autoconfirm === true || data.autoconfirm === true)) {
      findings.push({
        ruleId: "auth.mailer_autoconfirm",
        severity: "MEDIUM",
        category: "Auth",
        title: "Email confirmation is disabled (mailer_autoconfirm)",
        detail: "New accounts are usable without verifying the e-mail address.",
      });
    }
    if (signupOpen && data.phone_autoconfirm === true) {
      findings.push({
        ruleId: "auth.phone_autoconfirm",
        severity: "MEDIUM",
        category: "Auth",
        title: "Phone confirmation is disabled (phone_autoconfirm)",
        detail: "New accounts are usable without verifying the phone number.",
      });
    }
  } else if (settings.status === null) {
    findings.push({
      ruleId: "auth.settings_unreachable",
      severity: "INFO",
      category: "Auth",
      title: "Auth settings not reachable from this environment",
      detail: settings.error,
    });
  } else {
    findings.push({
      ruleId: "auth.settings_unexpected",
      severity: "INFO",
      category: "Auth",
      title: `Auth settings returned HTTP ${settings.status}`,
      evidence: { status: settings.status },
    });
  }

  // 2. Admin endpoints (require service_role).
  for (const ep of ADMIN_ENDPOINTS) {
    const res = await request(ctx, ep.path);

    if (res.status === 401 || res.status === 403) {
      findings.push({
        ruleId: `auth.admin_${ep.id}_restricted`,
        severity: "OK",
        category: "Auth",
        title: `Admin ${ep.name} is properly restricted`,
      });
      continue;
    }

    if (res.status === null) {
      findings.push({
        ruleId: `auth.admin_${ep.id}_unreachable`,
        severity: "INFO",
        category: "Auth",
        title: `Admin ${ep.name} not reachable from this environment`,
      });
      continue;
    }

    if (res.status !== 200) {
      findings.push({
        ruleId: `auth.admin_${ep.id}_unexpected`,
        severity: "INFO",
        category: "Auth",
        title: `Admin ${ep.name} returned HTTP ${res.status}`,
        evidence: { status: res.status },
      });
      continue;
    }

    // A 200 with an unrecognized body (e.g. an HTML catch-all from a proxy) is
    // not proof of exposure; report it as INFO rather than a false CRITICAL.
    const evidence = ep.extract(res.data, ctx.includeSamples);
    if (evidence === null) {
      findings.push({
        ruleId: `auth.admin_${ep.id}_unexpected`,
        severity: "INFO",
        category: "Auth",
        title: `Admin ${ep.name} returned HTTP 200 with an unexpected body`,
      });
      continue;
    }

    if (fullAccess) {
      findings.push({
        ruleId: `auth.admin_${ep.id}_full_key`,
        severity: "INFO",
        category: "Auth",
        title: `Admin ${ep.name} reachable (expected with a full-access key)`,
      });
    } else {
      findings.push({
        ruleId: `auth.admin_${ep.id}_exposed`,
        severity: "CRITICAL",
        category: "Auth",
        title: `Admin ${ep.name} is reachable with a non-admin key`,
        detail:
          "This endpoint requires service_role. A public/limited key must never reach it.",
        evidence,
      });
    }
  }

  return findings;
}
