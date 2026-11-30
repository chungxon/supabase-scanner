/**
 * Key analysis check: classifies the key and reports on its privilege and
 * expiry. Needs no network access.
 *
 * Note: an anon / publishable key is public by design, so on its own it is only
 * INFO, not a finding that inflates every scan's risk. Real risk from a public
 * key comes from what it can actually read, which later checks measure.
 *
 * A full-access key (service_role / sb_secret_) is INFO here too: the owner
 * passed it to a local scan on purpose, which says nothing about the project.
 * The RLS check adds one LOW line that its policies were not tested.
 */

import type { Finding } from "../types.js";
import { classifyApiKey, decodeJwtPayload } from "../keys.js";

const DAY_SECONDS = 86_400;

export function analyzeKey(token: string): Finding[] {
  const findings: Finding[] = [];
  const { keyType, role } = classifyApiKey(token);

  if (keyType === "new") {
    if (role === "service_role") {
      findings.push({
        ruleId: "key.secret_exposed",
        severity: "INFO",
        category: "Key",
        title: "sb_secret_ key: full access, bypasses RLS",
        detail: "Secret key. Keep it server-side, never ship it client-side.",
      });
    } else {
      findings.push({
        ruleId: "key.publishable",
        severity: "INFO",
        category: "Key",
        title: "sb_publishable_ key: public by design",
        detail: "Safe to expose. Security depends on RLS policies.",
      });
    }
    return findings;
  }

  if (keyType === "unknown") {
    findings.push({
      ruleId: "key.unrecognized",
      severity: "MEDIUM",
      category: "Key",
      title: "Unrecognized API key format",
      detail: "Not a valid JWT or sb_ key. The scan may be limited.",
    });
    return findings;
  }

  // Legacy JWT.
  const payload = decodeJwtPayload(token) ?? {};

  if (role === "service_role") {
    findings.push({
      ruleId: "key.service_role_exposed",
      severity: "INFO",
      category: "Key",
      title: "service_role key: bypasses Row Level Security",
      detail: "Full database access. Keep it server-side, never ship it client-side.",
    });
  } else if (role === "anon") {
    findings.push({
      ruleId: "key.anon",
      severity: "INFO",
      category: "Key",
      title: "anon key: public by design",
      detail: "Safe to expose. Security depends on RLS policies.",
    });
  } else if (role === "authenticated") {
    findings.push({
      ruleId: "key.authenticated",
      severity: "MEDIUM",
      category: "Key",
      title: "authenticated user token",
      detail: "Scoped to one user. It should not be shared or embedded.",
    });
  } else {
    findings.push({
      ruleId: "key.role_other",
      severity: "INFO",
      category: "Key",
      title: `Key role: ${role}`,
    });
  }

  // An anon key is public by design and lives as long as the project's JWT
  // secret (legacy ones are issued for about 10 years), so its expiry is not a
  // risk. Expiry only matters for keys that carry privilege.
  if (role === "anon") return findings;

  const exp = typeof payload.exp === "number" ? payload.exp : undefined;
  if (exp === undefined) {
    findings.push({
      ruleId: "key.no_expiry",
      severity: "HIGH",
      category: "Key",
      title: "Token has no expiry",
      detail: "A non-expiring token cannot be retired by expiry; rotate with care.",
    });
  } else {
    const nowSeconds = Date.now() / 1000;
    if (exp < nowSeconds) {
      findings.push({
        ruleId: "key.expired",
        severity: "OK",
        category: "Key",
        title: "Token is expired",
        evidence: { expiresAt: new Date(exp * 1000).toISOString() },
      });
    } else {
      const days = Math.floor((exp - nowSeconds) / DAY_SECONDS);
      if (days > 3650) {
        findings.push({
          ruleId: "key.long_expiry",
          severity: "HIGH",
          category: "Key",
          title: `Token expiry is ${days} days (10+ years)`,
          detail: "Extremely long-lived tokens are hard to contain if leaked.",
          evidence: { days },
        });
      }
    }
  }

  return findings;
}
