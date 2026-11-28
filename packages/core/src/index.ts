/**
 * @supabase-scanner/core
 *
 * The detection engine. Pure and fetch-injected so the exact same code runs in
 * the CLI, the MCP server, and the browser. Checks return structured findings;
 * rendering lives in each surface.
 */

export type { Severity, Finding, FetchLike, ScanContext } from "./types.js";
export { SEVERITY_RANK } from "./types.js";

export type { KeyType, KeyInfo } from "./keys.js";
export { classifyApiKey, decodeJwtPayload, decodeJwtHeader } from "./keys.js";

export {
  SENSITIVE_COLUMN_PATTERNS,
  NON_SENSITIVE_FIELDS,
  isNonSensitiveField,
  classifyColumn,
} from "./rules/columns.js";
export type { ColumnMatch } from "./rules/columns.js";

export { VALUE_PATTERNS, scanValue, luhnValid } from "./rules/values.js";
export type { ValuePattern, ValueMatch } from "./rules/values.js";

export { maskValue } from "./mask.js";

export { analyzeKey } from "./checks/analyzeKey.js";
