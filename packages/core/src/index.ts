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
export { classifyApiKey, decodeJwtPayload, decodeJwtHeader, isPublicRole } from "./keys.js";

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
export { normalizeUrl, parseContentRangeCount } from "./util.js";
export { authHeaders, request } from "./http.js";
export type { HttpResult, RequestOptions } from "./http.js";

export { analyzeKey } from "./checks/analyzeKey.js";
export {
  enumerateTables,
  cleanTableNames,
  columnsFromOpenApi,
} from "./checks/enumerateTables.js";
export type { EnumerateResult } from "./checks/enumerateTables.js";
export { checkRls } from "./checks/rls.js";
export { checkColumns } from "./checks/columns.js";
export { checkStorage } from "./checks/storage.js";
export { checkAuth } from "./checks/auth.js";

export { scanProject } from "./scan.js";
export type { ScanInput, ScanReport } from "./scan.js";

export { formatForAI } from "./aiPrompt.js";
export { SCAN_LIMITS, scanLimits } from "./limits.js";
