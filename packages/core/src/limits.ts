/**
 * What a scan with a public key cannot see. Shown next to the findings so a
 * clean report does not read as "secure". Keep each line true to what the
 * checks actually probe: reads only (the storage list call is a read-only
 * POST), as the key's own role, in the public schema, with no function or
 * Edge Function probes.
 */

import type { ScanReport } from "./scan.js";

/** Limits that hold for every scan that reached the target. */
export const SCAN_LIMITS: readonly string[] = [
  "Writes: the scan only reads, so insert, update and delete are not tested.",
  "Signed-in users: access is checked only as this key's role.",
  "Database functions (RPC): who can call them is not checked.",
  "Edge Functions: whether each one requires a JWT is not checked.",
  "Storage: only visible buckets are listed; uploads and deletes are not tested.",
];

const TABLES_LISTED = "Tables: only the public schema is checked.";
const TABLES_GUESSED =
  "Tables: only common names and names you add, in the public schema, are checked.";
const COLUMNS_HIDDEN = "Column names: not checked, since the API spec is hidden.";

/** The limits to show for a report: none when the target was never reached. */
export function scanLimits(report: ScanReport): readonly string[] {
  const rules = new Set(report.findings.map((f) => f.ruleId));
  if (rules.has("scan.target_unreachable")) return [];
  // With the OpenAPI spec open, every public table was listed; otherwise the
  // scan could only probe names it guessed or was given.
  // Column names come only from the spec, so a hidden spec means no column check.
  return rules.has("tables.enumerable")
    ? [...SCAN_LIMITS, TABLES_LISTED]
    : [...SCAN_LIMITS, TABLES_GUESSED, COLUMNS_HIDDEN];
}
