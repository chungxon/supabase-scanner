/**
 * Core types shared across every scanner surface (CLI, Web, MCP).
 *
 * The engine never prints. Checks return structured {@link Finding} objects and
 * each renderer (CLI text, JSON, web UI) decides how to show them.
 */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | "OK";

/** Severity ordering for sorting and overall-risk roll-up (higher = worse). */
export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
  OK: 0,
};

/**
 * A single scan result. `ruleId` is stable and machine-readable so downstream
 * tools can filter, suppress, or track findings over time.
 */
export interface Finding {
  ruleId: string;
  severity: Severity;
  category: string;
  title: string;
  detail?: string;
  /** Structured, non-secret context (counts, masked samples, names). */
  evidence?: Record<string, unknown>;
}

/** The subset of the Fetch API the engine uses. Injected so it runs anywhere. */
export type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    redirect?: "error" | "follow" | "manual";
  },
) => Promise<{
  status: number;
  ok: boolean;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}>;

/** Everything a check needs to talk to a Supabase project. */
export interface ScanContext {
  /** Normalized base URL, e.g. https://xxxx.supabase.co (no trailing slash). */
  baseUrl: string;
  /** The API key / JWT under test. */
  token: string;
  /** Injected fetch implementation. */
  fetch: FetchLike;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
  /**
   * Whether findings may include masked sample values. CLI/Web may enable this;
   * MCP keeps it false so scanned data never enters an agent's context.
   */
  includeSamples: boolean;
}
