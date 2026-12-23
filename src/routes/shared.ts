// Shared plumbing for the PR3a read routes (PROXY_V1 §10.2, §10.3, §11.4).
//
// Route modules return a small decision object instead of a Response: the
// Worker entry adds the request id, CORS headers and standard security headers.
// Keeping this here avoids a circular import between the route modules and
// index.ts.

import { canonicalizeName } from "../names";
import {
  fetchUpstream,
  parseUpstreamJson,
  upstreamRetryAfter,
  isSecondaryRateLimit,
  type UpstreamResponse,
} from "../upstream";

export type ReadRouteResult =
  | { kind: "json"; status: number; body: unknown; headers?: Record<string, string> }
  | { kind: "error"; status: number; code: string; reason: string; retryAfter?: number };

export interface ReadRouteDeps {
  fetchImpl: typeof fetch;
  /** Downscoped installation token for this request only. Never logged. */
  token: string;
  org: string;
  allowlist: ReadonlySet<string>;
}

export function jsonResult(status: number, body: unknown, headers?: Record<string, string>): ReadRouteResult {
  return headers === undefined ? { kind: "json", status, body } : { kind: "json", status, body, headers };
}

export function errorResult(status: number, code: string, reason: string, retryAfter?: number): ReadRouteResult {
  return retryAfter === undefined
    ? { kind: "error", status, code, reason }
    : { kind: "error", status, code, reason, retryAfter };
}

export function upstreamErrorResult(): ReadRouteResult {
  return errorResult(502, "upstream_error", "upstream_error");
}

export function listTruncatedResult(): ReadRouteResult {
  return errorResult(502, "upstream_error", "list_truncated");
}

/**
 * Maps a non-2xx upstream answer to the client code (§10.3, §11.4):
 *   3xx / 401 / 403 / 5xx / other -> 502 upstream_error
 *   403 secondary or 429        -> 503 upstream_rate_limited + Retry-After (cap 60)
 *   422                         -> 400 invalid_request
 *   404                         -> per route: client 404 or 502
 * Returns null for 2xx.
 */
export function mapUpstreamFailure(
  response: UpstreamResponse,
  notFound: "not_found" | "upstream_error" = "upstream_error",
): ReadRouteResult | null {
  const { status, headers } = response;
  if (status >= 200 && status < 300) return null;
  if (status === 429 || isSecondaryRateLimit(status, headers)) {
    return errorResult(503, "upstream_rate_limited", "upstream_rate_limited", upstreamRetryAfter(headers));
  }
  if (status === 404 && notFound === "not_found") return errorResult(404, "not_found", "not_found");
  if (status === 422) return errorResult(400, "invalid_request", "invalid_request");
  return upstreamErrorResult();
}

export type UpstreamCall = { ok: true; response: UpstreamResponse } | { ok: false; result: ReadRouteResult };

/** One upstream call; transport errors (timeout, network, >1 MiB) are 502. */
export async function requestUpstream(deps: ReadRouteDeps, method: "GET", path: string): Promise<UpstreamCall> {
  try {
    const response = await fetchUpstream(deps.fetchImpl, { method, path, token: deps.token });
    return { ok: true, response };
  } catch {
    return { ok: false, result: upstreamErrorResult() };
  }
}

export type DecodedJson = { ok: true; value: unknown } | { ok: false; result: ReadRouteResult };

export function decodeJson(response: UpstreamResponse): DecodedJson {
  try {
    return { ok: true, value: parseUpstreamJson(response.body) };
  } catch {
    return { ok: false, result: upstreamErrorResult() };
  }
}

// ---------------------------------------------------------------------------
// Paginated upstream lists (§6.4).
// ---------------------------------------------------------------------------

export const UPSTREAM_LIST_PAGE_SIZE = 100;
export const UPSTREAM_LIST_MAX_ITEMS = 1000;
const UPSTREAM_LIST_MAX_PAGES = UPSTREAM_LIST_MAX_ITEMS / UPSTREAM_LIST_PAGE_SIZE;

export interface UpstreamListPage {
  totalCount: number;
  items: unknown[];
}

export type CollectedUpstreamList =
  | { ok: true; items: unknown[] }
  | { ok: false; result: ReadRouteResult };

/**
 * Reads all pages (`per_page=100`) of an upstream list, up to 1000 items.
 * Exceeding the cap is an error (§6.4: better an error than an incomplete
 * list): 502 upstream_error with reason list_truncated.
 */
export async function collectUpstreamList(
  deps: ReadRouteDeps,
  path: string,
  parsePage: (body: unknown) => UpstreamListPage | null,
): Promise<CollectedUpstreamList> {
  const items: unknown[] = [];
  let totalCount: number | null = null;

  for (let page = 1; page <= UPSTREAM_LIST_MAX_PAGES; page++) {
    const call = await requestUpstream(deps, "GET", `${path}?per_page=${UPSTREAM_LIST_PAGE_SIZE}&page=${page}`);
    if (!call.ok) return { ok: false, result: call.result };
    const failure = mapUpstreamFailure(call.response);
    if (failure !== null) return { ok: false, result: failure };

    const decoded = decodeJson(call.response);
    if (!decoded.ok) return { ok: false, result: decoded.result };
    const parsed = parsePage(decoded.value);
    if (parsed === null) return { ok: false, result: upstreamErrorResult() };

    if (totalCount === null) {
      totalCount = parsed.totalCount;
      if (totalCount > UPSTREAM_LIST_MAX_ITEMS) return { ok: false, result: listTruncatedResult() };
    } else if (parsed.totalCount !== totalCount) {
      // The upstream list changed under us; do not return a mixed snapshot.
      return { ok: false, result: upstreamErrorResult() };
    }

    items.push(...parsed.items);
    if (items.length > UPSTREAM_LIST_MAX_ITEMS) return { ok: false, result: listTruncatedResult() };
    if (items.length >= totalCount) break;
    if (parsed.items.length < UPSTREAM_LIST_PAGE_SIZE) break; // upstream ended early
  }

  if (totalCount === null || items.length < totalCount) return { ok: false, result: listTruncatedResult() };
  return { ok: true, items };
}

export interface ResourceEntry {
  name: string;
  created_at: string;
  updated_at: string;
}

/**
 * §6.4 steps 1-5: canonicalize each upstream name, drop invalid/non-allowed
 * ones, deduplicate, and keep only `name`, `created_at`, `updated_at` (never
 * `value`). Returns null when an item does not have the upstream shape.
 */
export function filterResourceEntries(
  rawItems: readonly unknown[],
  allowlist: ReadonlySet<string>,
): ResourceEntry[] | null {
  const seen = new Set<string>();
  const entries: ResourceEntry[] = [];
  for (const item of rawItems) {
    if (!isRecord(item)) return null;
    if (typeof item.name !== "string") return null;
    const canonical = canonicalizeName(item.name);
    if (!canonical.ok) continue;
    if (!allowlist.has(canonical.name)) continue;
    if (seen.has(canonical.name)) continue;
    if (typeof item.created_at !== "string" || typeof item.updated_at !== "string") return null;
    seen.add(canonical.name);
    entries.push({ name: canonical.name, created_at: item.created_at, updated_at: item.updated_at });
  }
  return entries;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
