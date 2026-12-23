import { describe, expect, it } from "vitest";
import { NAME_RE, canonicalizeName, checkName } from "../src/names";

const ALLOWLIST = new Set(["NVIDIA_API_KEY_1", "OTHER_KEY"]);

describe("canonicalizeName (§6.2 steps 1-6)", () => {
  it.each([
    ["nvidia_api_key_1", "NVIDIA_API_KEY_1"],
    ["NVIDIA_API_KEY_1", "NVIDIA_API_KEY_1"],
    ["%6eVIDIA_API_KEY_1", "NVIDIA_API_KEY_1"], // single decode
    ["Mixed_Case_9", "MIXED_CASE_9"],
    ["A", "A"],
    ["A".repeat(64), "A".repeat(64)],
  ])("accepts %s -> %s", (raw, expected) => {
    expect(canonicalizeName(raw)).toEqual({ ok: true, name: expected });
  });

  it.each([
    ["%252F", "double encoding"], // decode once -> "%2F", still contains %
    ["%2541", "double-encoded A: decode-once leaves %41; decode-twice would yield A"],
    ["%2F", "decodes to /"],
    ["a/b", "slash"],
    ["_A", "must start with a letter"],
    ["1A", "must start with a letter"],
    ["A".repeat(65), "too long"],
    ["A*", "wildcard"],
    ["A?", "wildcard"],
    ["A B", "space"],
    ["A+B", "plus"],
    ["A%00", "NUL"],
    ["ÜNICODE", "non-ASCII"],
    ["", "empty"],
    ["A-B", "dash"],
  ])("rejects %s (%s)", (raw) => {
    expect(canonicalizeName(raw)).toEqual({ ok: false, reason: "invalid_name" });
  });

  it("rejects malformed percent escapes as invalid_request (decode error)", () => {
    expect(canonicalizeName("%")).toEqual({ ok: false, reason: "invalid_request" });
    expect(canonicalizeName("%zz")).toEqual({ ok: false, reason: "invalid_request" });
  });

  it("pins the strict canonical regex", () => {
    expect(NAME_RE.test("NVIDIA_API_KEY_1")).toBe(true);
    expect(NAME_RE.test("_A")).toBe(false);
    expect(NAME_RE.test("A".repeat(65))).toBe(false);
  });
});

describe("checkName (§6.2 steps 7-8)", () => {
  it("accepts exactly the allowlisted canonical name", () => {
    expect(checkName("nvidia_api_key_1", ALLOWLIST)).toEqual({ ok: true, name: "NVIDIA_API_KEY_1" });
    expect(checkName("%6eVIDIA_API_KEY_1", ALLOWLIST)).toEqual({ ok: true, name: "NVIDIA_API_KEY_1" });
  });

  it("is exact: no wildcard, prefix or suffix matching", () => {
    for (const raw of ["NVIDIA_API_KEY", "NVIDIA_API_KEY_10", "NVIDIA_API_KEY_1_X", "OTHER"]) {
      expect(checkName(raw, ALLOWLIST)).toMatchObject({ ok: false, status: 403, code: "name_not_allowed" });
    }
  });

  it("an empty allowlist denies every name", () => {
    expect(checkName("NVIDIA_API_KEY_1", new Set())).toMatchObject({
      ok: false,
      status: 403,
      code: "name_not_allowed",
    });
  });

  it("maps invalid names to 400 invalid_request", () => {
    expect(checkName("1A", ALLOWLIST)).toMatchObject({ ok: false, status: 400, code: "invalid_request" });
    expect(checkName("%252F", ALLOWLIST)).toMatchObject({ ok: false, status: 400, code: "invalid_request" });
  });
});
