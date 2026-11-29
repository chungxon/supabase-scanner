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
    "access_token", "refresh_token", "auth_token", "token",
    "private_key", "priv_key",
    "credit_card", "card_number", "card_num", "cc_number", "cvv", "cvc", "ccv",
    "ssn", "social_security", "social_security_number",
    "encryption_key", "master_key",
  ],
  HIGH: [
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

/**
 * Classify a column name against the sensitive patterns.
 *
 * Matching is done on underscore-delimited word segments so that a pattern only
 * matches whole words (contiguous subsequence), avoiding false positives like
 * "image" matching "age". Returns the match, or null.
 */
export function classifyColumn(columnName: string): ColumnMatch | null {
  if (isNonSensitiveField(columnName)) return null;

  const segments = columnName.toLowerCase().split("_");

  for (const severity of SEVERITY_ORDER) {
    const patterns = SENSITIVE_COLUMN_PATTERNS[severity] ?? [];
    for (const pattern of patterns) {
      const parts = pattern.split("_");
      const span = parts.length;
      for (let i = 0; i + span <= segments.length; i++) {
        let equal = true;
        for (let j = 0; j < span; j++) {
          if (segments[i + j] !== parts[j]) {
            equal = false;
            break;
          }
        }
        if (equal) return { severity, pattern };
      }
    }
  }
  return null;
}
