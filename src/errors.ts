// One error mapping for the whole Worker (PROXY_V1 §10.3, §11.4, §13.2).
//
// Every error has exactly one code from §10.3, one HTTP status and at most a
// small set of audit reasons from §13.2. Route modules and the Worker entry
// never hardcode a status next to a code: they go through this table, and an
// audit reason is validated against it (an undocumented combination is never
// emitted). The §17.1 table test walks this table against the spec.

export const AUDIT_REASONS = [
  "invalid_request",
  "unauthenticated",
  "not_owner",
  "not_org_admin",
  "insufficient_scopes",
  "origin_denied",
  "not_found",
  "read_only",
  "name_not_allowed",
  "invalid_name",
  "policy_mismatch",
  "key_mismatch",
  "payload_too_large",
  "unsupported_media_type",
  "rate_limited",
  "config_invalid",
  "upstream_error",
  "upstream_rate_limited",
  "internal_error",
  "list_truncated",
  "token_revoke_failed",
] as const;

export type AuditReason = (typeof AUDIT_REASONS)[number];

const AUDIT_REASON_SET: ReadonlySet<string> = new Set(AUDIT_REASONS);

export function isAuditReason(value: string): value is AuditReason {
  return AUDIT_REASON_SET.has(value);
}

export const ERROR_CODES = [
  "invalid_request",
  "unauthorized",
  "forbidden",
  "not_found",
  "read_only",
  "name_not_allowed",
  "policy_mismatch",
  "key_mismatch",
  "payload_too_large",
  "unsupported_media_type",
  "rate_limited",
  "config_invalid",
  "upstream_error",
  "upstream_rate_limited",
  "internal_error",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

const ERROR_CODE_SET: ReadonlySet<string> = new Set(ERROR_CODES);

export function isErrorCode(value: string): value is ErrorCode {
  return ERROR_CODE_SET.has(value);
}

export interface ErrorMapping {
  readonly status: number;
  /** Allowed §13.2 reasons for this code; the first one is the default. */
  readonly reasons: readonly AuditReason[];
}

/**
 * §10.3 status + §13.2 reason table in one place. `forbidden` covers both
 * auth failures (`not_org_admin`, `insufficient_scopes`) and the CORS
 * rejection (`origin_denied`).
 */
export const ERROR_MAPPING = {
  invalid_request: { status: 400, reasons: ["invalid_request", "invalid_name"] },
  unauthorized: { status: 401, reasons: ["unauthenticated", "not_owner"] },
  forbidden: { status: 403, reasons: ["not_org_admin", "insufficient_scopes", "origin_denied"] },
  not_found: { status: 404, reasons: ["not_found"] },
  read_only: { status: 403, reasons: ["read_only"] },
  name_not_allowed: { status: 403, reasons: ["name_not_allowed"] },
  policy_mismatch: { status: 409, reasons: ["policy_mismatch"] },
  key_mismatch: { status: 409, reasons: ["key_mismatch"] },
  payload_too_large: { status: 413, reasons: ["payload_too_large"] },
  unsupported_media_type: { status: 415, reasons: ["unsupported_media_type"] },
  rate_limited: { status: 429, reasons: ["rate_limited"] },
  config_invalid: { status: 503, reasons: ["config_invalid"] },
  upstream_error: { status: 502, reasons: ["upstream_error", "list_truncated"] },
  upstream_rate_limited: { status: 503, reasons: ["upstream_rate_limited"] },
  internal_error: { status: 500, reasons: ["internal_error"] },
} as const satisfies Record<ErrorCode, ErrorMapping>;

export function errorStatus(code: ErrorCode): number {
  return ERROR_MAPPING[code].status;
}

/**
 * Clamps a reason to the documented set of its code. Callers always pass a
 * documented reason; the fallback keeps the audit schema valid even if a
 * future code path forgets one (tests pin the exact reasons).
 */
export function reasonFor(code: ErrorCode, reason: string): AuditReason {
  const allowed: readonly string[] = ERROR_MAPPING[code].reasons;
  return allowed.includes(reason) ? (reason as AuditReason) : ERROR_MAPPING[code].reasons[0];
}
