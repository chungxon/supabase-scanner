import { describe, it, expect } from "vitest";
import { classifyColumn, isNonSensitiveField } from "./columns.js";
import { scanValue, luhnValid } from "./values.js";

describe("classifyColumn", () => {
  it("flags sensitive columns at the right severity", () => {
    expect(classifyColumn("password")?.severity).toBe("CRITICAL");
    expect(classifyColumn("password_hash")?.severity).toBe("CRITICAL");
    expect(classifyColumn("user_email")?.severity).toBe("HIGH");
    expect(classifyColumn("username")?.severity).toBe("MEDIUM");
    // The longer, more specific pattern wins over the HIGH "address".
    expect(classifyColumn("ip_address")?.severity).toBe("MEDIUM");
    expect(classifyColumn("home_address")?.severity).toBe("HIGH");
  });

  it("splits camelCase and kebab-case names into words", () => {
    expect(classifyColumn("passwordHash")?.severity).toBe("CRITICAL");
    expect(classifyColumn("apiKey")?.severity).toBe("CRITICAL");
    expect(classifyColumn("dateOfBirth")?.pattern).toBe("date_of_birth");
    expect(classifyColumn("phone-number")?.severity).toBe("HIGH");
    expect(classifyColumn("SSN")?.severity).toBe("CRITICAL");
    expect(classifyColumn("imageURL")).toBeNull();
    expect(classifyColumn("createdAt")).toBeNull();
  });

  it("keeps named tokens CRITICAL but a bare token segment HIGH", () => {
    expect(classifyColumn("refresh_token")?.severity).toBe("CRITICAL");
    expect(classifyColumn("accessToken")?.severity).toBe("CRITICAL");
    expect(classifyColumn("token_type")?.severity).toBe("HIGH");
  });

  it("matches on whole word segments, not substrings", () => {
    // "image" must not match the "age" pattern.
    expect(classifyColumn("image")).toBeNull();
    expect(classifyColumn("image_url")).toBeNull();
    // but a real "age" segment is matched.
    expect(classifyColumn("user_age")?.pattern).toBe("age");
  });

  it("skips the non-sensitive exclusion list", () => {
    expect(classifyColumn("id")).toBeNull();
    expect(classifyColumn("created_at")).toBeNull();
    expect(classifyColumn("role")).toBeNull();
    expect(isNonSensitiveField("metadata")).toBe(true);
  });
});

describe("scanValue", () => {
  it("detects emails and masks-worthy PII", () => {
    expect(scanValue("jane@example.com").map((m) => m.name)).toContain("EMAIL");
  });

  it("validates credit cards with Luhn", () => {
    // 4242 4242 4242 4242 is a Luhn-valid test card.
    expect(scanValue("4242 4242 4242 4242").map((m) => m.name)).toContain(
      "CREDIT_CARD",
    );
    // Same shape but Luhn-invalid must not match.
    expect(scanValue("1234 5678 9012 3456").map((m) => m.name)).not.toContain(
      "CREDIT_CARD",
    );
  });

  it("requires enough digits for a phone match", () => {
    expect(scanValue("123-45").map((m) => m.name)).not.toContain("PHONE");
    expect(scanValue("+1 415-555-0132").map((m) => m.name)).toContain("PHONE");
  });

  it("ignores very short values", () => {
    expect(scanValue("a@b")).toEqual([]);
  });
});

describe("luhnValid", () => {
  it("accepts a valid number and rejects an invalid one", () => {
    expect(luhnValid("4242424242424242")).toBe(true);
    expect(luhnValid("1234567890123456")).toBe(false);
    expect(luhnValid("123")).toBe(false); // too short
  });
});
