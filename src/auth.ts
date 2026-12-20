// Authentication and authorization (PROXY_V1 §5): one Bearer user token,
// GET /user must be the numeric owner id, then org membership must be
// active/admin. No caching, no token storage, no token in query/cookie.

import type { Config } from "./config";

export const GITHUB_API = "https://api.github.com";

export const AUTH_REASONS = [
  "invalid_request",
  "unauthenticated",
  "not_owner",
  "not_org_admin",
  "insufficient_scopes",
] as const;

export type AuthReason = (typeof AUTH_REASONS)[number];

export interface AuthUser {
  id: number;
  login: string;
}

export type AuthResult =
  | { ok: true; user: AuthUser }
  | { ok: false; status: 400 | 401 | 403; code: "invalid_request" | "unauthorized" | "forbidden"; reason: AuthReason };

const QUERY_TOKEN_PARAMS = ["access_token", "token", "auth", "authorization", "code"] as const;
const ALLOWED_SCOPES = new Set(["read:org"]);

function reject(status: 400 | 401 | 403, code: "invalid_request" | "unauthorized" | "forbidden", reason: AuthReason): AuthResult {
  return { ok: false, status, code, reason };
}

export type BearerParseResult = { ok: true; token: string } | { ok: false; result: AuthResult };

/** §5.2 header parsing, including the merged-multiple-headers case. */
export function parseBearerToken(headers: Headers): BearerParseResult {
  const raw = headers.get("authorization");
  if (raw === null) return { ok: false, result: reject(401, "unauthorized", "unauthenticated") };
  // Workers merges repeated Authorization headers with ", ".
  if (raw.includes(",")) return { ok: false, result: reject(400, "invalid_request", "invalid_request") };
  const match = /^Bearer ([^\s]+)$/i.exec(raw);
  if (!match) return { ok: false, result: reject(401, "unauthorized", "unauthenticated") };
  const token = match[1] as string;
  if (/[\x00-\x1f\x7f]/.test(token)) {
    return { ok: false, result: reject(401, "unauthorized", "unauthenticated") };
  }
  // Installation and refresh tokens are never accepted as user tokens.
  if (token.startsWith("ghs_") || token.startsWith("ghr_")) {
    return { ok: false, result: reject(401, "unauthorized", "unauthenticated") };
  }
  return { ok: true, token };
}

function upstreamHeaders(token: string): Record<string, string> {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "User-Agent": "fah-proxy",
  };
}

async function githubGet(url: string, token: string, fetchImpl: typeof fetch): Promise<Response | null> {
  try {
    return await fetchImpl(url, {
      method: "GET",
      headers: upstreamHeaders(token),
      redirect: "manual",
    });
  } catch {
    return null;
  }
}

function isJsonContentType(value: string | null): boolean {
  if (value === null) return false;
  const mediaType = value.split(";")[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

interface UserCheck {
  ok: true;
  user: AuthUser;
  scopes: string | null;
}

type UserCheckResult = UserCheck | { ok: false; failure: AuthResult };

async function checkUser(token: string, ownerUserId: number, fetchImpl: typeof fetch): Promise<UserCheckResult> {
  const response = await githubGet(`${GITHUB_API}/user`, token, fetchImpl);
  if (response === null || response.status !== 200) return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  if (!isJsonContentType(response.headers.get("content-type"))) {
    return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  }
  if (body === null || typeof body !== "object") return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  const record = body as Record<string, unknown>;
  if (record.type !== "User") return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  if (
    typeof record.id !== "number" ||
    !Number.isSafeInteger(record.id) ||
    record.id !== ownerUserId
  ) {
    return { ok: false, failure: reject(401, "unauthorized", "not_owner") };
  }
  if (typeof record.login !== "string" || record.login.length === 0) {
    return { ok: false, failure: reject(401, "unauthorized", "unauthenticated") };
  }
  return { ok: true, user: { id: record.id, login: record.login }, scopes: response.headers.get("x-oauth-scopes") };
}

/**
 * Scope policy (§5.6): when GitHub sends X-OAuth-Scopes, anything outside
 * {read:org} is rejected. Fine-grained tokens may omit the header; the org
 * membership checks then decide.
 */
export function scopesAllowed(header: string | null): boolean {
  if (header === null) return true;
  const scopes = header
    .split(",")
    .map((scope) => scope.trim())
    .filter((scope) => scope.length > 0);
  return scopes.every((scope) => ALLOWED_SCOPES.has(scope));
}

async function checkOrgAdmin(
  org: string,
  login: string,
  token: string,
  fetchImpl: typeof fetch,
): Promise<AuthResult | null> {
  const memberUrl = `${GITHUB_API}/orgs/${encodeURIComponent(org)}/members/${encodeURIComponent(login)}`;
  const member = await githubGet(memberUrl, token, fetchImpl);
  // Only 204 is a member; redirects (manual) are never followed and are a deny.
  if (member === null || member.status !== 204) return reject(403, "forbidden", "not_org_admin");

  const membershipUrl = `${GITHUB_API}/orgs/${encodeURIComponent(org)}/memberships/${encodeURIComponent(login)}`;
  const membership = await githubGet(membershipUrl, token, fetchImpl);
  if (membership === null || membership.status !== 200) {
    return reject(403, "forbidden", "not_org_admin");
  }
  let body: unknown;
  try {
    body = await membership.json();
  } catch {
    return reject(403, "forbidden", "not_org_admin");
  }
  if (body === null || typeof body !== "object") return reject(403, "forbidden", "not_org_admin");
  const record = body as Record<string, unknown>;
  if (record.state !== "active" || record.role !== "admin") {
    return reject(403, "forbidden", "not_org_admin");
  }
  return null;
}

export async function authenticate(
  request: Request,
  config: Config,
  fetchImpl: typeof fetch = fetch,
): Promise<AuthResult> {
  const url = new URL(request.url);
  for (const param of QUERY_TOKEN_PARAMS) {
    if (url.searchParams.has(param)) return reject(400, "invalid_request", "invalid_request");
  }
  // Cookie is rejected wholesale; its value is never read.
  if (request.headers.has("cookie")) return reject(400, "invalid_request", "invalid_request");

  const parsed = parseBearerToken(request.headers);
  if (!parsed.ok) return parsed.result;

  const user = await checkUser(parsed.token, config.ownerUserId, fetchImpl);
  if (!user.ok) return user.failure;
  if (!scopesAllowed(user.scopes)) return reject(403, "forbidden", "insufficient_scopes");

  const orgFailure = await checkOrgAdmin(config.githubOrg, user.user.login, parsed.token, fetchImpl);
  if (orgFailure !== null) return orgFailure;

  return { ok: true, user: user.user };
}
