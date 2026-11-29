/**
 * Masking for sample values that appear in findings. The goal is to show enough
 * to be recognizable while never printing a full secret.
 */

import type { Severity } from "./types.js";

export function maskValue(value: unknown, severity: Severity): string {
  if (value === null || value === undefined) return "NULL";
  const s = String(value);
  if (s === "") return "(empty)";

  if (severity === "CRITICAL") {
    return s.slice(0, 1) + "*".repeat(Math.min(s.length - 1, 15));
  }
  if (severity === "HIGH") {
    if (s.includes("@")) {
      const parts = s.split("@");
      const local = parts[0] ?? "";
      const domain = parts[parts.length - 1] ?? "";
      return local.slice(0, 2) + "***@" + domain;
    }
    return s.slice(0, 2) + "*".repeat(Math.min(s.length - 2, 10));
  }
  return s.slice(0, 3) + "***";
}
