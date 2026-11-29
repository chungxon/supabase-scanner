/**
 * Storage check. Lists buckets via `/storage/v1/bucket`, then (for a public key
 * only) probes whether objects can be enumerated inside each one.
 *
 * The real signal is: can a public/limited key list buckets or their objects at
 * all? A service_role key can by design, so for it this is informational, not a
 * finding. Public buckets are surfaced as LOW because they are world-readable by
 * URL, which is sometimes intended and sometimes an accident.
 */

import type { Finding, ScanContext } from "../types.js";
import { request } from "../http.js";
import { maskValue } from "../mask.js";
import { isPublicRole } from "../keys.js";

/** Max buckets to probe for objects, to bound requests on large projects. */
const MAX_BUCKETS_PROBED = 20;
/** Page size for the object-list probe; a full page means "at least this many". */
const OBJECT_PROBE_LIMIT = 100;

/** Keep only the object entries of an array parsed from an untrusted response. */
function objectEntries(data: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(data)) return [];
  return data.filter(
    (e): e is Record<string, unknown> => !!e && typeof e === "object",
  );
}

export async function checkStorage(
  ctx: ScanContext,
  role: string,
): Promise<Finding[]> {
  const findings: Finding[] = [];
  const publicKey = isPublicRole(role);

  const res = await request(ctx, "/storage/v1/bucket");

  if (res.status === null) {
    findings.push({
      ruleId: "storage.unreachable",
      severity: "INFO",
      category: "Storage",
      title: "Storage API not reachable from this environment",
      detail: res.error,
    });
    return findings;
  }

  if (res.status === 401 || res.status === 403) {
    findings.push({
      ruleId: "storage.restricted",
      severity: "OK",
      category: "Storage",
      title: "Bucket listing is properly restricted for this key",
    });
    return findings;
  }

  if (res.status !== 200 || !Array.isArray(res.data)) {
    findings.push({
      ruleId: "storage.unexpected",
      severity: "INFO",
      category: "Storage",
      title: `Storage bucket listing returned HTTP ${res.status}`,
      evidence: { status: res.status },
    });
    return findings;
  }

  const buckets = objectEntries(res.data);

  if (buckets.length === 0) {
    findings.push({
      ruleId: "storage.no_buckets",
      severity: "OK",
      category: "Storage",
      title: "No storage buckets visible to this key",
    });
    return findings;
  }

  if (publicKey) {
    findings.push({
      ruleId: "storage.bucket_list_public",
      severity: "HIGH",
      category: "Storage",
      title: `${buckets.length} bucket(s) listable by a public key`,
      detail:
        "A public/limited key should not enumerate all buckets. Review storage access policies.",
      evidence: { buckets: buckets.length },
    });
  } else {
    findings.push({
      ruleId: "storage.bucket_list",
      severity: "INFO",
      category: "Storage",
      title: `${buckets.length} bucket(s) listable with this key`,
      evidence: { buckets: buckets.length },
    });
  }

  let probed = 0;
  for (const bucket of buckets) {
    const isPublic = bucket.public === true;
    const name = typeof bucket.name === "string" ? bucket.name : null;

    if (isPublic) {
      findings.push({
        ruleId: "storage.public_bucket",
        severity: "LOW",
        category: "Storage",
        title: `Public bucket: ${name ?? "(unnamed)"}`,
        detail:
          "Objects in a public bucket are world-readable by URL. Confirm this is intended.",
        evidence: { bucket: name ?? "(unnamed)" },
      });
    }

    // Object enumeration requires a select policy on storage.objects regardless
    // of the bucket's public flag. For a service_role key it always works, so
    // only probe public keys where a hit means a permissive policy. Needs a
    // real bucket name, and is bounded to keep request count sane.
    if (!publicKey || name === null || probed >= MAX_BUCKETS_PROBED) continue;
    probed++;

    const list = await request(
      ctx,
      `/storage/v1/object/list/${encodeURIComponent(name)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prefix: "", limit: OBJECT_PROBE_LIMIT, offset: 0 }),
      },
    );

    if (list.status !== 200) continue;
    const objects = objectEntries(list.data);
    if (objects.length === 0) continue;

    const atLeast = objects.length >= OBJECT_PROBE_LIMIT;
    const shown = atLeast ? `${OBJECT_PROBE_LIMIT}+` : `${objects.length}`;
    const evidence: Record<string, unknown> = {
      bucket: name,
      objects: objects.length,
      ...(atLeast ? { truncated: true } : {}),
    };
    if (ctx.includeSamples) {
      evidence.sample = objects
        .slice(0, 5)
        .map((o) => maskValue(typeof o.name === "string" ? o.name : "?", "MEDIUM"));
    }
    findings.push({
      ruleId: "storage.objects_readable",
      severity: isPublic ? "MEDIUM" : "HIGH",
      category: "Storage",
      title: `${shown} object(s) listable in ${
        isPublic ? "public" : "non-public"
      } bucket ${name} by a public key`,
      detail: isPublic
        ? "Expected for a public bucket; listed here for awareness."
        : "A public key can enumerate objects in a non-public bucket. Check storage policies.",
      evidence,
    });
  }

  return findings;
}
