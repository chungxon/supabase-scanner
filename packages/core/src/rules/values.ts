/**
 * Cell-value sensitivity rules: regexes that detect sensitive data inside
 * actual values, as a second signal beyond column names.
 */

import type { Severity } from "../types.js";

export interface ValuePattern {
  name: string;
  regex: RegExp;
  severity: Severity;
  description: string;
  /** Minimum digit count, for patterns prone to short false positives. */
  minDigits?: number;
  /** Require a Luhn-valid number (credit cards). */
  luhn?: boolean;
}

export const VALUE_PATTERNS: ValuePattern[] = [
  {
    name: "EMAIL",
    regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/,
    severity: "HIGH",
    description: "email address",
  },
  {
    name: "CREDIT_CARD",
    regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b/,
    severity: "CRITICAL",
    description: "credit card number",
    luhn: true,
  },
  {
    name: "JWT",
    regex: /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/,
    severity: "CRITICAL",
    description: "JWT token",
  },
  {
    name: "PHONE",
    regex: /(?:\+\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}/,
    severity: "HIGH",
    description: "phone number",
    minDigits: 10,
  },
  {
    name: "SSN",
    regex: /\b\d{3}-\d{2}-\d{4}\b/,
    severity: "CRITICAL",
    description: "SSN",
  },
  {
    name: "IP_ADDRESS",
    regex:
      /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/,
    severity: "MEDIUM",
    description: "IP address",
  },
];

/** Validate a string of digits with the Luhn checksum. */
export function luhnValid(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    const code = digits.charCodeAt(i) - 48;
    if (code < 0 || code > 9) return false;
    let d = code;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

export interface ValueMatch {
  name: string;
  severity: Severity;
  description: string;
}

/**
 * Scan a single cell value for sensitive patterns. Returns every pattern that
 * matches, after per-pattern validation (digit count, Luhn).
 */
export function scanValue(value: unknown): ValueMatch[] {
  if (value === null || value === undefined) return [];
  const s = String(value);
  if (s.length < 5) return [];

  const matches: ValueMatch[] = [];
  for (const pattern of VALUE_PATTERNS) {
    const hit = pattern.regex.exec(s);
    if (!hit) continue;

    if (pattern.minDigits !== undefined) {
      const digitCount = (s.match(/\d/g) ?? []).length;
      if (digitCount < pattern.minDigits) continue;
    }
    if (pattern.luhn) {
      const digits = hit[0].replace(/\D/g, "");
      if (!luhnValid(digits)) continue;
    }
    matches.push({
      name: pattern.name,
      severity: pattern.severity,
      description: pattern.description,
    });
  }
  return matches;
}
