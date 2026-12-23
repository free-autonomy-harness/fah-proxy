import { describe, expect, it } from "vitest";
import {
  AUDIT_REASONS,
  ERROR_CODES,
  ERROR_MAPPING,
  errorStatus,
  isAuditReason,
  isErrorCode,
  reasonFor,
} from "../src/errors";

// §10.3, transcribed from the spec independently of the implementation.
const SPEC_STATUS: Readonly<Record<string, number>> = {
  invalid_request: 400,
  unauthorized: 401,
  forbidden: 403,
  not_found: 404,
  read_only: 403,
  name_not_allowed: 403,
  policy_mismatch: 409,
  key_mismatch: 409,
  payload_too_large: 413,
  unsupported_media_type: 415,
  rate_limited: 429,
  config_invalid: 503,
  upstream_error: 502,
  upstream_rate_limited: 503,
  internal_error: 500,
};

describe("§10.3 error code table", () => {
  it("contains exactly the documented codes", () => {
    expect([...ERROR_CODES].sort()).toEqual(Object.keys(SPEC_STATUS).sort());
    for (const code of ERROR_CODES) expect(isErrorCode(code)).toBe(true);
    expect(isErrorCode("teapot")).toBe(false);
  });

  it("maps every code to its documented HTTP status", () => {
    for (const code of ERROR_CODES) {
      expect(errorStatus(code), code).toBe(SPEC_STATUS[code]);
    }
  });
});

describe("§13.2 reason table", () => {
  it("gives every code at least one documented reason", () => {
    for (const code of ERROR_CODES) {
      const reasons = ERROR_MAPPING[code].reasons;
      expect(reasons.length, code).toBeGreaterThan(0);
      for (const reason of reasons) expect(isAuditReason(reason), `${code}: ${reason}`).toBe(true);
    }
  });

  it("covers every §13.2 reason (token_revoke_failed is service-only, not a client code)", () => {
    const used = new Set<string>();
    for (const code of ERROR_CODES) for (const reason of ERROR_MAPPING[code].reasons) used.add(reason);
    const expected = AUDIT_REASONS.filter((reason) => reason !== "token_revoke_failed");
    expect([...used].sort()).toEqual([...expected].sort());
  });

  it("keeps the documented code -> reason pairs", () => {
    // Spot checks from the §13.2 table.
    expect(ERROR_MAPPING.invalid_request.reasons).toContain("invalid_name");
    expect(ERROR_MAPPING.unauthorized.reasons).toEqual(["unauthenticated", "not_owner"]);
    expect(ERROR_MAPPING.forbidden.reasons).toContain("origin_denied");
    expect(ERROR_MAPPING.forbidden.reasons).toContain("not_org_admin");
    expect(ERROR_MAPPING.forbidden.reasons).toContain("insufficient_scopes");
    expect(ERROR_MAPPING.upstream_error.reasons).toContain("list_truncated");
  });

  it("never invents a reason for a code", () => {
    expect(reasonFor("upstream_error", "list_truncated")).toBe("list_truncated");
    expect(reasonFor("invalid_request", "invalid_name")).toBe("invalid_name");
    // Undocumented combinations fall back to the code's default, never pass through.
    expect(reasonFor("unauthorized", "internal_error")).toBe("unauthenticated");
    expect(reasonFor("read_only", "policy_mismatch")).toBe("read_only");
  });
});
