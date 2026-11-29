/**
 * Column-name sensitivity rules, kept as data so they can be audited and
 * extended without touching logic.
 */

import type { Severity } from "../types.js";

/** Sensitive column-name patterns grouped by severity. */
export const SENSITIVE_COLUMN_PATTERNS: Record<string, string[]> = {
  CRITICAL: [
    "password", "passwd", "pass_hash", "password_hash", "hashed_password",
    "secret", "secret_key", "api_key", "apikey", "api_secret",
    "access_token", "refresh_token", "auth_token",
    "private_key", "priv_key",
    "credit_card", "card_number", "card_num", "cc_number", "cvv", "cvc", "ccv",
    "ssn", "social_security", "social_security_number",
    "encryption_key", "master_key",
  ],
  HIGH: [
    // A bare "token" segment is often a type or count (token_type), so it is
    // HIGH; the named token kinds above stay CRITICAL.
    "token",
    "email", "email_address", "user_email",
    "phone", "phone_number", "mobile", "mobile_number", "telephone",
    "address", "street_address", "home_address", "mailing_address",
    "date_of_birth", "dob", "birth_date", "birthday",
    "salary", "income", "compensation", "wage",
    "bank_account", "account_number", "iban", "routing_number",
    "drivers_license", "driver_license", "passport_number",
    "tax_id", "ein", "tin",
  ],
  MEDIUM: [
    "first_name", "last_name", "full_name", "display_name",
    "username", "user_name", "login",
    "ip_address", "ip_addr", "client_ip", "remote_addr",
    "location", "geo_location", "latitude", "longitude", "lat", "lng",
    "age", "gender", "race", "ethnicity", "religion",
    "medical", "diagnosis", "health",
  ],
};

/**
 * Column names that must never be flagged even if they contain a sensitive
 * substring (e.g. "image" must not match "age").
 */
export const NON_SENSITIVE_FIELDS: ReadonlySet<string> = new Set([
  "id", "uuid", "uid",
  "created_at", "updated_at", "deleted_at", "modified_at", "created_by", "updated_by",
  "description", "title", "content", "body", "text", "note", "notes",
  "name", "label", "slug", "handle",
  "image", "image_url", "avatar", "avatar_url", "icon", "thumbnail",
  "photo", "picture", "logo", "banner", "cover",
  "url", "link", "href", "src", "source",
  "type", "kind", "category", "status", "state", "role",
  "count", "total", "amount", "quantity", "size",
  "color", "colour", "theme",
  "author", "creator", "owner",
  "search_vector", "vector", "embedding",
  "metadata", "meta", "config", "options", "settings",
  "is_active", "is_deleted", "is_public", "is_verified",
  "enabled", "disabled", "visible", "hidden",
  "sort_order", "position", "rank", "priority", "weight",
  "currency", "language", "locale", "timezone",
  "example_emails",
]);

const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM"];

export function isNonSensitiveField(columnName: string): boolean {
  return NON_SENSITIVE_FIELDS.has(columnName.toLowerCase());
}

export interface ColumnMatch {
  severity: Severity;
  pattern: string;
}

/** Lowercase word segments: splits on `_`, `-`, spaces and camelCase. */
function segmentsOf(columnName: string): string[] {
  return columnName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[_\-\s]+/)
    .filter((s) => s !== "");
}

function containsRun(segments: string[], parts: string[]): boolean {
  for (let i = 0; i + parts.length <= segments.length; i++) {
    if (parts.every((p, j) => segments[i + j] === p)) return true;
  }
  return false;
}

/**
 * Classify a column name against the sensitive patterns.
 *
 * Matching is done on word segments (`password_hash`, `passwordHash` and
 * `password-hash` all give "password", "hash") so that a pattern only matches
 * whole words, avoiding false positives like "image" matching "age". The most
 * specific match wins: a longer pattern beats a shorter one ("ip_address" is
 * MEDIUM, not the HIGH of "address"), then the higher severity. Returns the
 * match, or null.
 */
export function classifyColumn(columnName: string): ColumnMatch | null {
  if (isNonSensitiveField(columnName)) return null;

  const segments = segmentsOf(columnName);
  if (isNonSensitiveField(segments.join("_"))) return null;

  let best: (ColumnMatch & { span: number }) | null = null;
  for (const severity of SEVERITY_ORDER) {
    for (const pattern of SENSITIVE_COLUMN_PATTERNS[severity] ?? []) {
      const parts = pattern.split("_");
      // Same span: the earlier (higher) severity found first is kept.
      if (best && parts.length <= best.span) continue;
      if (containsRun(segments, parts)) {
        best = { severity, pattern, span: parts.length };
      }
    }
  }
  return best ? { severity: best.severity, pattern: best.pattern } : null;
}
