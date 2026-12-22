// Structured audit events (PROXY_V1 §13.2, §13.3).
//
// Exactly the field set of §13.2, one JSON line per event through
// `console.log` (Cloudflare Workers Logs is the only sink, §13.3). Values are
// only enums, route templates, canonical names, the config org, the owner
// identity, numeric statuses, key ids (string), a policy hash and counters:
// never a token, JWT, key, body, variable value, ciphertext, upstream message,
// IP or raw name (§13.1).

import type { Route } from "./router";

/** The exact allowed field set, in §13.2 order. */
export const AUDIT_FIELDS = [
  "ts",
  "request_id",
  "route",
  "method",
  "org",
  "actor_id",
  "actor_login",
  "resource_type",
  "resource_name",
  "action",
  "outcome",
  "http_status",
  "upstream_status",
  "reason",
  "key_id",
  "policy_hash",
  "resource_existed",
  "result_count",
  "duration_ms",
  "cf_ray",
] as const;

export type AuditOutcome = "ok" | "error";
export type AuditAction = "read" | "write" | "delete" | "auth" | "preflight" | "none";
export type AuditResourceType = "variable" | "secret" | "none";

export interface AuditEvent {
  ts: string;
  request_id: string;
  route: string;
  method: string;
  org: string | null;
  actor_id: number | null;
  actor_login: string | null;
  resource_type: AuditResourceType;
  resource_name: string | null;
  action: AuditAction;
  outcome: AuditOutcome;
  http_status: number;
  upstream_status: number | null;
  reason: string | null;
  key_id: string | null;
  policy_hash: string | null;
  resource_existed: boolean | null;
  result_count: number | null;
  duration_ms: number;
  cf_ray: string | null;
}

export interface RouteFacts {
  resourceType: AuditResourceType;
  action: AuditAction;
}

/** The largest time value a Date can represent (ECMA-262). */
const MAX_DATE_MS = 8.64e15;

/**
 * A clock is not trusted to be finite or in range: `new Date(NaN)` throws and
 * `emit` would lose the whole event. Epoch is the explicit marker for an
 * unusable timestamp; a valid clock is always emitted as-is.
 */
function safeTimestamp(ms: number): string {
  const valid = Number.isFinite(ms) && Math.abs(ms) <= MAX_DATE_MS;
  return new Date(valid ? ms : 0).toISOString();
}

/** Non-finite clocks must not leak NaN/Infinity into a field (JSON writes null). */
function safeDurationMs(startMs: number, endMs: number): number {
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return 0;
  const duration = Math.round(endMs - startMs);
  return Number.isFinite(duration) ? Math.max(0, duration) : 0;
}

/**
 * A non-finite status would serialize as `null`, silently breaking the §13.2
 * schema. It can only come from a bug, so it is normalized to the internal
 * error status, keeping the event and its reason.
 */
function safeStatus(status: number): number {
  return Number.isFinite(status) ? Math.trunc(status) : 500;
}

function safeUpstreamStatus(status: number | null): number | null {
  return status !== null && !Number.isFinite(status) ? null : status;
}

/**
 * Non-secret facts derived from the matched route template. The route string
 * is always a template (`GET /v1/actions/secrets/{name}`), never a raw path.
 */
export function routeFacts(route: string): RouteFacts {
  if (route.startsWith("OPTIONS ")) return { resourceType: "none", action: "preflight" };
  if (route === "GET /health") return { resourceType: "none", action: "read" };
  if (route === "GET /v1/whoami") return { resourceType: "none", action: "auth" };
  if (route.startsWith("GET /v1/actions/variables")) return { resourceType: "variable", action: "read" };
  if (route.startsWith("GET /v1/actions/secrets")) return { resourceType: "secret", action: "read" };
  if (route.startsWith("PUT /v1/actions/secrets")) return { resourceType: "secret", action: "write" };
  if (route.startsWith("DELETE /v1/actions/secrets")) return { resourceType: "secret", action: "delete" };
  return { resourceType: "none", action: "none" };
}

/**
 * `policy_hash = sha256(visibility + "\n" + sorted(ids).join(","))[0:16]`
 * (§13.2). `sorted` is numeric ascending; ids are ignored unless the
 * visibility is exactly "selected".
 */
export async function policyHash(visibility: string, ids: readonly number[]): Promise<string> {
  const sorted = visibility === "selected" ? [...ids].sort((a, b) => a - b) : [];
  const input = `${visibility}\n${sorted.join(",")}`;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input)));
  let hex = "";
  for (const byte of digest) hex += byte.toString(16).padStart(2, "0");
  return hex.slice(0, 16);
}

/**
 * One request's audit record. The Worker entry creates it, fills it as the
 * request moves through the §11.1 phases and emits it exactly once at the end.
 */
export class AuditRecord {
  private readonly requestId: string;
  private readonly method: string;
  private readonly cfRay: string | null;
  private readonly startedAtMs: number;
  private readonly now: () => number;

  private route = "unknown";
  private org: string | null = null;
  private actorId: number | null = null;
  private actorLogin: string | null = null;
  private resourceType: AuditResourceType = "none";
  private resourceName: string | null = null;
  private action: AuditAction = "none";
  private upstreamStatus: number | null = null;
  private reason: string | null = null;
  private keyId: string | null = null;
  private policyHashValue: string | null = null;
  private resourceExisted: boolean | null = null;
  private resultCount: number | null = null;

  constructor(requestId: string, method: string, cfRay: string | null, now: () => number = Date.now) {
    this.requestId = requestId;
    this.method = method.toUpperCase();
    this.cfRay = cfRay;
    this.now = now;
    this.startedAtMs = now();
  }

  /** Records the path template for this method, or "unknown". */
  setRoute(method: string, route: Pick<Route, "path"> | null): void {
    this.route = route === null ? "unknown" : `${method.toUpperCase()} ${route.path}`;
    const facts = routeFacts(this.route);
    this.resourceType = facts.resourceType;
    this.action = facts.action;
  }

  setOrg(org: string | null): void {
    this.org = org;
  }

  setActor(id: number | null, login: string | null): void {
    this.actorId = id;
    this.actorLogin = login;
  }

  /** Only the canonical name after the §6.2 pipeline; never a raw segment. */
  setResourceName(name: string | null): void {
    this.resourceName = name;
  }

  setUpstreamStatus(status: number | null): void {
    this.upstreamStatus = status;
  }

  setReason(reason: string | null): void {
    this.reason = reason;
  }

  setKeyId(keyId: string | null): void {
    this.keyId = keyId;
  }

  setPolicyHash(hash: string | null): void {
    this.policyHashValue = hash;
  }

  setResourceExisted(existed: boolean | null): void {
    this.resourceExisted = existed;
  }

  setResultCount(count: number | null): void {
    this.resultCount = count;
  }

  toEvent(httpStatus: number): AuditEvent {
    // A 2xx/3xx never carries a failure reason: the §13.2 enum has none for
    // success, and `resource_existed` exists only for DELETE secret.
    const status = safeStatus(httpStatus);
    const outcome: AuditOutcome = status >= 400 ? "error" : "ok";
    const nowMs = this.now();
    // An unusable status was normalized to 500: an error without a documented
    // reason would be a half-filled event, so mark it internal_error.
    const reason = outcome === "ok" ? null : (this.reason ?? (status !== httpStatus ? "internal_error" : null));
    return {
      ts: safeTimestamp(nowMs),
      request_id: this.requestId,
      route: this.route,
      method: this.method,
      org: this.org,
      actor_id: this.actorId,
      actor_login: this.actorLogin,
      resource_type: this.resourceType,
      resource_name: this.resourceName,
      action: this.action,
      outcome,
      http_status: status,
      upstream_status: safeUpstreamStatus(this.upstreamStatus),
      reason,
      key_id: this.keyId,
      policy_hash: this.policyHashValue,
      resource_existed: this.resourceExisted,
      result_count: this.resultCount,
      duration_ms: safeDurationMs(this.startedAtMs, nowMs),
      cf_ray: this.cfRay,
    };
  }

  /** Emits the request event. Never throws into the response path. */
  emit(httpStatus: number): void {
    try {
      console.log(JSON.stringify(this.toEvent(httpStatus)));
    } catch {
      // Audit must never break an already-decided response.
    }
  }

  /**
   * Separate event for a failed token revoke (§7.3, §13.2): outcome error,
   * resource_type none, action auth, reason token_revoke_failed with the
   * DELETE status. It never replaces the request event's own reason.
   */
  emitTokenRevokeFailure(upstreamStatus: number | null, httpStatus: number): void {
    const nowMs = this.now();
    const event: AuditEvent = {
      ts: safeTimestamp(nowMs),
      request_id: this.requestId,
      route: this.route,
      method: this.method,
      org: this.org,
      actor_id: this.actorId,
      actor_login: this.actorLogin,
      resource_type: "none",
      resource_name: null,
      action: "auth",
      outcome: "error",
      http_status: safeStatus(httpStatus),
      upstream_status: safeUpstreamStatus(upstreamStatus),
      reason: "token_revoke_failed",
      key_id: null,
      policy_hash: null,
      resource_existed: null,
      result_count: null,
      duration_ms: safeDurationMs(this.startedAtMs, nowMs),
      cf_ray: this.cfRay,
    };
    try {
      console.log(JSON.stringify(event));
    } catch {
      // Same rule: bookkeeping only.
    }
  }
}
