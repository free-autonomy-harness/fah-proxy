// fah-proxy Worker entry (PROXY_V1 §11.1 processing order).
//
// PR1 is the auth shell: fail-closed config, CORS, Durable Object rate
// limit, Bearer owner+org-admin auth, and exactly two routes:
//   GET /health      (no config, no CORS, no rate limit, no auth)
//   GET /v1/whoami   (owner only)
//
// PR3a adds the read routes (variables list/get, secrets list, public key):
// the installation token is minted right before the upstream call with the
// exact downscoped permissions of the route and revoked in `finally`.
// Write routes do not exist yet (PR3b).

import { authenticate } from "./auth";
import { parseConfig, type Config, type Env } from "./config";
import { evaluateCors } from "./cors";
import {
  AppAuthError,
  createAppJwtProvider,
  createInstallationIdProvider,
  createInstallationTokenProvider,
} from "./github-app";
import { checkName } from "./names";
import { capabilityForRoute, permissionsForCapability, type RouteCapability } from "./permissions";
import {
  preAuthRateLimit,
  settleRateLimit,
  type RateBucket,
  type RateDecision,
} from "./rate-limit";
import { matchPath, matchRoute, type RouteMatch } from "./router";
import { handleSecretsList, handlePublicKey } from "./routes/secrets-read";
import type { ReadRouteDeps, ReadRouteResult } from "./routes/shared";
import { handleVariableGet, handleVariablesList } from "./routes/variables";

export { RateLimiter } from "./rate-limit";

export interface HandlerDeps {
  fetchImpl?: typeof fetch;
}

interface ExtraHeaders {
  [header: string]: string;
}

/** §11.3: request URLs are limited to 2 KiB. */
const MAX_URL_LENGTH = 2048;

function baseHeaders(requestId: string): ExtraHeaders {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Request-Id": requestId,
    "Vary": "Origin",
  };
}

function jsonResponse(
  status: number,
  body: unknown,
  requestId: string,
  extra: ExtraHeaders = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...baseHeaders(requestId),
      "Content-Type": "application/json; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'",
      ...extra,
    },
  });
}

function errorResponse(
  status: number,
  code: string,
  requestId: string,
  extra: ExtraHeaders = {},
): Response {
  return jsonResponse(status, { error: code, request_id: requestId }, requestId, extra);
}

function rateLimitedResponse(retryAfter: number, requestId: string, extra: ExtraHeaders = {}): Response {
  return errorResponse(429, "rate_limited", requestId, { ...extra, "Retry-After": String(retryAfter) });
}

function routeResultResponse(result: ReadRouteResult, requestId: string, corsHeaders: ExtraHeaders): Response {
  if (result.kind === "json") {
    return jsonResponse(result.status, result.body, requestId, {
      ...corsHeaders,
      ...(result.headers ?? {}),
    });
  }
  const extra: ExtraHeaders = { ...corsHeaders };
  if (result.retryAfter !== undefined) extra["Retry-After"] = String(result.retryAfter);
  return errorResponse(result.status, result.code, requestId, extra);
}

/** Read-route dispatch (PR3a). Write routes are added by PR3b. */
async function dispatchReadRoute(matched: RouteMatch, deps: ReadRouteDeps): Promise<ReadRouteResult | null> {
  switch (matched.route.id) {
    case "GET /v1/actions/variables":
      return handleVariablesList(deps);
    case "GET /v1/actions/variables/{name}": {
      const rawName = matched.params.name;
      if (rawName === undefined) return null;
      return handleVariableGet(deps, rawName);
    }
    case "GET /v1/actions/secrets":
      return handleSecretsList(deps);
    case "GET /v1/actions/secrets/public-key":
      return handlePublicKey(deps);
    default:
      return null;
  }
}

/**
 * Mints one downscoped installation token for the matched route, runs the
 * read handler and revokes the token in `finally` (§7.3, §7.4). A revoke
 * failure never changes the client response.
 */
async function runAppRoute(
  matched: RouteMatch,
  capability: RouteCapability,
  config: Config,
  fetchImpl: typeof fetch,
  requestId: string,
  corsHeaders: ExtraHeaders,
): Promise<Response> {
  const jwtProvider = createAppJwtProvider({
    appId: config.githubAppId,
    privateKeyPkcs8: config.appPrivateKey.pkcs8,
  });
  const installationIdProvider = createInstallationIdProvider({
    org: config.githubOrg,
    jwtProvider,
    fetchImpl,
  });
  const tokenProvider = createInstallationTokenProvider({ installationIdProvider, jwtProvider, fetchImpl });

  // Name pipeline before minting: an invalid / non-allowlisted name must not
  // even cost an installation token (§6.2; the handler re-checks).
  if (matched.route.id === "GET /v1/actions/variables/{name}") {
    const checked = checkName(matched.params.name ?? "", config.allowedSecretNames);
    if (!checked.ok) return errorResponse(checked.status, checked.code, requestId, corsHeaders);
  }

  try {
    const token = await tokenProvider.get(permissionsForCapability(capability));
    const deps: ReadRouteDeps = {
      fetchImpl,
      token,
      org: config.githubOrg,
      allowlist: config.allowedSecretNames,
    };
    const result = await dispatchReadRoute(matched, deps);
    if (result === null) return errorResponse(404, "not_found", requestId, corsHeaders);
    return routeResultResponse(result, requestId, corsHeaders);
  } catch (error) {
    if (error instanceof AppAuthError) {
      if (error.reason === "config_invalid") return errorResponse(503, "config_invalid", requestId, corsHeaders);
      if (error.reason === "upstream_error") return errorResponse(502, "upstream_error", requestId, corsHeaders);
    }
    // Never expose exception details (§11.4).
    return errorResponse(500, "internal_error", requestId, corsHeaders);
  } finally {
    try {
      await tokenProvider.dispose();
    } catch {
      // Bookkeeping only: the request outcome is already decided.
    }
  }
}

async function dispatchRequest(request: Request, env: Env, requestId: string, deps: HandlerDeps): Promise<Response> {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  // /health is fully isolated (§10.1, §11.2): no config, no CORS headers, no
  // Durable Object, no auth, no GitHub. Only GET exists on it.
  if (url.pathname === "/health") {
    if (method === "GET") return jsonResponse(200, { status: "ok" }, requestId);
    return errorResponse(404, "not_found", requestId);
  }

  const parsed = parseConfig(env);
  if (!parsed.ok) return errorResponse(503, "config_invalid", requestId);
  const config = parsed.config;

  const limiter = env.RATE_LIMITER;
  if (limiter === undefined) return errorResponse(503, "config_invalid", requestId);
  const rateEnv = { RATE_LIMITER: limiter, DEPLOYMENT_SALT: config.deploymentSalt };

  // §11.2: an allowed Origin gets ACAO on every response, including 4xx/5xx
  // produced before the CORS phase. A foreign Origin never gets it.
  const originCorsHeaders = (): ExtraHeaders => {
    const origin = request.headers.get("origin");
    return origin !== null && origin === config.allowedOrigin
      ? { "Access-Control-Allow-Origin": config.allowedOrigin }
      : {};
  };

  // Phase 1: common increment + auth bucket check, before CORS/auth/upstream.
  let preAuth: RateDecision;
  try {
    preAuth = await preAuthRateLimit(rateEnv, request);
  } catch {
    return errorResponse(500, "internal_error", requestId, originCorsHeaders());
  }
  if (!preAuth.allowed) {
    return rateLimitedResponse(preAuth.retryAfter, requestId, originCorsHeaders());
  }

  let settled = false;
  const settle = async (bucket: RateBucket): Promise<RateDecision> => {
    if (settled) return { allowed: true, retryAfter: 0 };
    settled = true;
    return settleRateLimit(rateEnv, request, bucket);
  };
  const settleQuietly = async (bucket: RateBucket): Promise<void> => {
    try {
      await settle(bucket);
    } catch {
      // Bookkeeping for an already-decided response; never change that response.
    }
  };

  if (method === "OPTIONS") {
    try {
      const route = matchPath(url.pathname);
      const cors = evaluateCors(request, config.allowedOrigin, route);
      if (cors.kind === "not_found") return errorResponse(404, "not_found", requestId);
      if (cors.kind === "denied") return errorResponse(403, "forbidden", requestId);
      return new Response(null, { status: 204, headers: { ...baseHeaders(requestId), ...cors.headers } });
    } finally {
      // OPTIONS always settles into the auth bucket (§12 phase 2).
      await settleQuietly("auth");
    }
  }

  // CORS check before auth (§11.1). /health already returned above.
  const cors = evaluateCors(request, config.allowedOrigin, matchPath(url.pathname));
  if (cors.kind === "denied") {
    await settleQuietly("auth");
    return errorResponse(403, "forbidden", requestId);
  }
  const corsHeaders = cors.headers;

  const auth = await authenticate(request, config, fetchImpl);
  if (!auth.ok) {
    await settleQuietly("auth");
    const extra: ExtraHeaders = { ...corsHeaders };
    if (auth.status === 401) extra["WWW-Authenticate"] = "Bearer";
    return errorResponse(auth.status, auth.code, requestId, extra);
  }

  // Phase 2: exactly one class bucket, before route handling.
  const bucket: RateBucket = method === "GET" ? "read" : "write";
  let settlement: RateDecision;
  try {
    settlement = await settle(bucket);
  } catch {
    return errorResponse(500, "internal_error", requestId, corsHeaders);
  }
  if (!settlement.allowed) return rateLimitedResponse(settlement.retryAfter, requestId, corsHeaders);

  // Step 5: URL, route, name, allowlist, read-only, body (§11.1).
  if (url.href.length > MAX_URL_LENGTH) return errorResponse(400, "invalid_request", requestId, corsHeaders);

  const matched = matchRoute(method, url.pathname);
  if (matched === null) return errorResponse(404, "not_found", requestId, corsHeaders);

  if (matched.route.id === "GET /v1/whoami") {
    return jsonResponse(
      200,
      { id: auth.user.id, login: auth.user.login, org_admin: true },
      requestId,
      corsHeaders,
    );
  }

  const capability = capabilityForRoute(method, url.pathname);
  if (capability === null) return errorResponse(404, "not_found", requestId, corsHeaders);

  return runAppRoute(matched, capability, config, fetchImpl, requestId, corsHeaders);
}

export async function handleRequest(request: Request, env: Env, deps: HandlerDeps = {}): Promise<Response> {
  const requestId = crypto.randomUUID();
  try {
    return await dispatchRequest(request, env, requestId, deps);
  } catch {
    // Never expose exception details (§11.4).
    return errorResponse(500, "internal_error", requestId);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
