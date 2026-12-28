// fah-proxy Worker entry (PROXY_V1 §11.1 processing order).
//
// PR1 built the auth shell: fail-closed config, CORS, Durable Object rate
// limit, Bearer owner+org-admin auth.
// PR3a added the read routes (variables, secrets, public key); PR3b the
// sealed write routes (PUT/DELETE secret) behind PROXY_READ_ONLY="false".
// PR3c adds the §13.2 audit event (emitted exactly once per request, in the
// entry), the single §10.3/§13.2 error mapping, and the §11.3 limits.
//
// The installation token is minted right before the upstream call with the
// exact downscoped permissions of the route and revoked in `finally`; a
// failed revoke is its own audit event and never changes the response.

import { appCredentialStore, type AppCredentialStore } from "./app-credentials";
import { AuditRecord, policyHash } from "./audit";
import { authenticate } from "./auth";
import { isValidOrigin, parseConfig, type Config, type Env } from "./config";
import { evaluateCors } from "./cors";
import { errorStatus, reasonFor, type AuditReason, type ErrorCode } from "./errors";
import {
  AppAuthError,
  createInstallationTokenProvider,
  type RevokeOutcome,
} from "./github-app";
import type { FetchLimits } from "./limited-fetch";
import { checkName } from "./names";
import { capabilityForRoute, permissionsForCapability, type RouteCapability } from "./permissions";
import type { PolicyConfig } from "./policy";
import { preAuthRateLimit, settleRateLimit, type RateBucket, type RateDecision } from "./rate-limit";
import { matchPath, matchRoute, type RouteMatch } from "./router";
import { handlePublicKey, handleSecretsList } from "./routes/secrets-read";
import { handleSecretDelete, handleSecretPut, isJsonContentType, readLimitedRequestBody } from "./routes/secrets-write";
import type { RouteDeps, RouteResult } from "./routes/shared";
import { handleVariableGet, handleVariablesList } from "./routes/variables";
import { parseSealedPayload, publicKeyCache, PublicKeyCache, type SealedPayload } from "./sealed";

export { RateLimiter } from "./rate-limit";

export interface HandlerDeps {
  fetchImpl?: typeof fetch;
  /** Test seam for the in-memory public-key cache; defaults to the isolate cache. */
  publicKeyCache?: PublicKeyCache;
  /** Test seam for the per-isolate App JWT / installation-id cache. */
  appCredentials?: AppCredentialStore;
  /** Test seams for the bounded auth/App GitHub fetches (§11.3). */
  authFetchLimits?: FetchLimits;
  appFetchLimits?: FetchLimits;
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

/**
 * One error response: status comes from the §10.3 table, the audit reason is
 * validated against the §13.2 table. No caller hardcodes a status.
 */
function errorResponse(
  audit: AuditRecord,
  code: ErrorCode,
  reason: string,
  requestId: string,
  extra: ExtraHeaders = {},
): Response {
  audit.setReason(reasonFor(code, reason));
  return jsonResponse(errorStatus(code), { error: code, request_id: requestId }, requestId, extra);
}

function rateLimitedResponse(
  audit: AuditRecord,
  retryAfter: number,
  requestId: string,
  extra: ExtraHeaders = {},
): Response {
  return errorResponse(audit, "rate_limited", "rate_limited", requestId, {
    ...extra,
    "Retry-After": String(retryAfter),
  });
}

function applyRouteAudit(audit: AuditRecord, result: RouteResult): void {
  const facts = result.audit;
  if (facts === undefined) return;
  if (facts.upstreamStatus !== undefined) audit.setUpstreamStatus(facts.upstreamStatus);
  if (facts.keyId !== undefined) audit.setKeyId(facts.keyId);
  if (facts.resourceExisted !== undefined) audit.setResourceExisted(facts.resourceExisted);
  if (facts.resultCount !== undefined) audit.setResultCount(facts.resultCount);
}

function routeResultResponse(
  audit: AuditRecord,
  result: RouteResult,
  requestId: string,
  corsHeaders: ExtraHeaders,
): Response {
  applyRouteAudit(audit, result);
  if (result.kind === "json") {
    audit.setReason(null);
    return jsonResponse(result.status, result.body, requestId, {
      ...corsHeaders,
      ...(result.headers ?? {}),
    });
  }
  if (result.kind === "empty") {
    audit.setReason(null);
    return new Response(null, { status: result.status, headers: { ...baseHeaders(requestId), ...corsHeaders } });
  }
  const reason: AuditReason = reasonFor(result.code, result.reason);
  audit.setReason(reason);
  const extra: ExtraHeaders = { ...corsHeaders };
  if (result.retryAfter !== undefined) extra["Retry-After"] = String(result.retryAfter);
  // Our codes and request id always win over extra fields; key_id is a
  // non-secret string (§10.2, §13.2).
  const body: Record<string, unknown> = { ...(result.extraBody ?? {}), error: result.code, request_id: requestId };
  return jsonResponse(errorStatus(result.code), body, requestId, extra);
}

/** Exact route dispatch. Unknown ids are 404 (router decides). */
async function dispatchRoute(
  matched: RouteMatch,
  deps: RouteDeps,
  sealed: SealedPayload | undefined,
  policy: PolicyConfig,
): Promise<RouteResult | null> {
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
    case "PUT /v1/actions/secrets/{name}": {
      const rawName = matched.params.name;
      if (rawName === undefined || sealed === undefined) return null;
      return handleSecretPut(deps, rawName, sealed, policy);
    }
    case "DELETE /v1/actions/secrets/{name}": {
      const rawName = matched.params.name;
      if (rawName === undefined) return null;
      return handleSecretDelete(deps, rawName);
    }
    default:
      return null;
  }
}

/**
 * Mints one downscoped installation token for the matched route, runs the
 * handler and revokes the token in `finally` (§7.3, §7.4). A revoke failure
 * never changes the client response; it becomes a separate audit event.
 */
async function runAppRoute(
  matched: RouteMatch,
  capability: RouteCapability,
  config: Config,
  fetchImpl: typeof fetch,
  cache: PublicKeyCache,
  credentials: AppCredentialStore,
  appFetchLimits: FetchLimits,
  requestId: string,
  corsHeaders: ExtraHeaders,
  sealed: SealedPayload | undefined,
  audit: AuditRecord,
): Promise<Response> {
  // §7.1/§7.2: the JWT (8-minute reuse) and the installation id (1-hour
  // cache) are isolate-scoped, not per-request. The installation token
  // holder below stays per-request and is revoked in `finally`.
  const { jwtProvider, installIdProvider } = credentials.get({
    appId: config.githubAppId,
    org: config.githubOrg,
    privateKeyPkcs8: config.appPrivateKey.pkcs8,
    fetchImpl,
    limits: appFetchLimits,
  });

  // Known once the response is decided; the revoke records are emitted in the
  // `finally`, after the main path assigned it.
  let clientStatus = errorStatus("internal_error");
  // A revoke can fail before the client response exists (mint retry); queue
  // the outcomes so the separate audit record always carries the final status.
  const revokeFailures: RevokeOutcome[] = [];
  const tokenProvider = createInstallationTokenProvider({
    installationIdProvider: installIdProvider,
    jwtProvider,
    fetchImpl,
    limits: appFetchLimits,
    onRevokeFailure: (outcome) => revokeFailures.push(outcome),
  });

  try {
    const policy: PolicyConfig = {
      visibility: config.secretVisibility,
      selectedRepositoryIds: config.selectedRepositoryIds,
    };
    // §13.2 policy_hash is a fact of the configured policy; compute it for
    // mutating requests only (it is never derived from a client value).
    if (matched.route.id.startsWith("PUT ")) {
      try {
        audit.setPolicyHash(await policyHash(policy.visibility, policy.selectedRepositoryIds));
      } catch {
        audit.setPolicyHash(null);
      }
    }

    const token = await tokenProvider.get(permissionsForCapability(capability));
    const deps: RouteDeps = {
      fetchImpl,
      token,
      org: config.githubOrg,
      allowlist: config.allowedSecretNames,
      publicKeyCache: cache,
      publicKeyCacheSeconds: config.publicKeyCacheSeconds,
    };
    const result = await dispatchRoute(matched, deps, sealed, policy);
    if (result === null) {
      const response = errorResponse(audit, "not_found", "not_found", requestId, corsHeaders);
      clientStatus = response.status;
      return response;
    }
    const response = routeResultResponse(audit, result, requestId, corsHeaders);
    clientStatus = response.status;
    return response;
  } catch (error) {
    // Any App-auth or mint failure invalidates the cached JWT/installation id
    // (401/404, rejected JWT, malformed installation response, network error):
    // the next request must re-resolve from GitHub instead of reusing stale
    // credentials. Installation tokens were already disposed in `finally`.
    credentials.invalidate(jwtProvider, installIdProvider);
    let response: Response;
    if (error instanceof AppAuthError) {
      audit.setUpstreamStatus(error.upstreamStatus);
      if (error.reason === "config_invalid") {
        response = errorResponse(audit, "config_invalid", "config_invalid", requestId, corsHeaders);
      } else if (error.reason === "upstream_error") {
        response = errorResponse(audit, "upstream_error", "upstream_error", requestId, corsHeaders);
      } else {
        // Never expose exception details (§11.4).
        response = errorResponse(audit, "internal_error", "internal_error", requestId, corsHeaders);
      }
    } else {
      response = errorResponse(audit, "internal_error", "internal_error", requestId, corsHeaders);
    }
    clientStatus = response.status;
    return response;
  } finally {
    try {
      await tokenProvider.dispose();
    } catch {
      // Bookkeeping only: the request outcome is already decided.
    }
    for (const outcome of revokeFailures) {
      audit.emitTokenRevokeFailure(outcome.upstreamStatus, clientStatus);
    }
  }
}

async function dispatchRequest(
  request: Request,
  env: Env,
  requestId: string,
  deps: HandlerDeps,
  audit: AuditRecord,
): Promise<Response> {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const cache = deps.publicKeyCache ?? publicKeyCache;
  const credentials = deps.appCredentials ?? appCredentialStore;
  const authFetchLimits = deps.authFetchLimits ?? {};
  const appFetchLimits = deps.appFetchLimits ?? {};
  const url = new URL(request.url);
  const method = request.method.toUpperCase();

  // The audit route is always a template (never a raw path/name). It is known
  // before any phase so even auth/config failures are attributable.
  audit.setRoute(method, matchPath(url.pathname));

  // /health is fully isolated (§10.1, §11.2): no config, no CORS headers, no
  // Durable Object, no auth, no GitHub. Only GET exists on it.
  if (url.pathname === "/health") {
    if (method === "GET") return jsonResponse(200, { status: "ok" }, requestId);
    return errorResponse(audit, "not_found", "not_found", requestId);
  }

  // §11.2: an allowed Origin gets ACAO on every response, including 4xx/5xx
  // produced before the CORS phase. A foreign Origin never gets it. While the
  // config is invalid the exact ALLOWED_ORIGIN may still be valid (another
  // field failed, or RATE_LIMITER is unbound): that exact origin gets ACAO on
  // the fail-closed 503 too; an invalid ALLOWED_ORIGIN never does (§4.2).
  const configuredOrigin =
    typeof env.ALLOWED_ORIGIN === "string" && isValidOrigin(env.ALLOWED_ORIGIN) ? env.ALLOWED_ORIGIN : null;
  const originCorsHeadersFor = (allowedOrigin: string | null): ExtraHeaders => {
    const origin = request.headers.get("origin");
    return allowedOrigin !== null && origin !== null && origin === allowedOrigin
      ? { "Access-Control-Allow-Origin": allowedOrigin }
      : {};
  };

  const parsed = parseConfig(env);
  if (!parsed.ok) {
    return errorResponse(audit, "config_invalid", "config_invalid", requestId, originCorsHeadersFor(configuredOrigin));
  }
  const config = parsed.config;
  audit.setOrg(config.githubOrg);

  const originCorsHeaders = (): ExtraHeaders => originCorsHeadersFor(config.allowedOrigin);

  const limiter = env.RATE_LIMITER;
  if (limiter === undefined) {
    return errorResponse(audit, "config_invalid", "config_invalid", requestId, originCorsHeaders());
  }
  const rateEnv = { RATE_LIMITER: limiter, DEPLOYMENT_SALT: config.deploymentSalt };

  // Phase 1: common increment + auth bucket check, before CORS/auth/upstream.
  let preAuth: RateDecision;
  try {
    preAuth = await preAuthRateLimit(rateEnv, request);
  } catch {
    return errorResponse(audit, "internal_error", "internal_error", requestId, originCorsHeaders());
  }
  if (!preAuth.allowed) {
    return rateLimitedResponse(audit, preAuth.retryAfter, requestId, originCorsHeaders());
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
      if (cors.kind === "not_found") return errorResponse(audit, "not_found", "not_found", requestId);
      if (cors.kind === "denied") return errorResponse(audit, "forbidden", "origin_denied", requestId);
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
    return errorResponse(audit, "forbidden", "origin_denied", requestId);
  }
  const corsHeaders = cors.headers;

  const auth = await authenticate(request, config, fetchImpl, authFetchLimits);
  if (!auth.ok) {
    await settleQuietly("auth");
    const extra: ExtraHeaders = { ...corsHeaders };
    if (errorStatus(auth.code) === 401) extra["WWW-Authenticate"] = "Bearer";
    return errorResponse(audit, auth.code, auth.reason, requestId, extra);
  }
  audit.setActor(auth.user.id, auth.user.login);

  // Phase 2: exactly one class bucket, before route handling.
  const bucket: RateBucket = method === "GET" ? "read" : "write";
  let settlement: RateDecision;
  try {
    settlement = await settle(bucket);
  } catch {
    return errorResponse(audit, "internal_error", "internal_error", requestId, corsHeaders);
  }
  if (!settlement.allowed) return rateLimitedResponse(audit, settlement.retryAfter, requestId, corsHeaders);

  // Step 5: URL, route, name, allowlist, read-only, body (§11.1).
  if (url.href.length > MAX_URL_LENGTH) {
    return errorResponse(audit, "invalid_request", "invalid_request", requestId, corsHeaders);
  }

  const matched = matchRoute(method, url.pathname);
  if (matched === null) return errorResponse(audit, "not_found", "not_found", requestId, corsHeaders);

  if (matched.route.id === "GET /v1/whoami") {
    return jsonResponse(
      200,
      { id: auth.user.id, login: auth.user.login, org_admin: true },
      requestId,
      corsHeaders,
    );
  }

  const capability = capabilityForRoute(method, url.pathname);
  if (capability === null) return errorResponse(audit, "not_found", "not_found", requestId, corsHeaders);

  // Name pipeline before minting: an invalid / non-allowlisted name must not
  // even cost an installation token (§6.2; the handler re-checks). Only the
  // canonical name ever reaches the audit.
  const rawName = matched.params.name;
  if (rawName !== undefined) {
    const checked = checkName(rawName, config.allowedSecretNames);
    if (!checked.ok) return errorResponse(audit, checked.code, checked.reason, requestId, corsHeaders);
    audit.setResourceName(checked.name);
  }

  // Read-only is checked before the body (§10.4, §11.1 step 5).
  if (capability === "secrets:write" && config.readOnly) {
    return errorResponse(audit, "read_only", "read_only", requestId, corsHeaders);
  }

  let sealed: SealedPayload | undefined;
  if (method === "PUT") {
    if (!isJsonContentType(request.headers.get("content-type"))) {
      return errorResponse(audit, "unsupported_media_type", "unsupported_media_type", requestId, corsHeaders);
    }
    const body = await readLimitedRequestBody(request);
    if (!body.ok) return routeResultResponse(audit, body.result, requestId, corsHeaders);
    // Payload validation is still step 5: it must not cost an App token.
    const parsedPayload = parseSealedPayload(body.text);
    if (!parsedPayload.ok) return errorResponse(audit, "invalid_request", "invalid_request", requestId, corsHeaders);
    sealed = parsedPayload.payload;
  }

  return runAppRoute(
    matched,
    capability,
    config,
    fetchImpl,
    cache,
    credentials,
    appFetchLimits,
    requestId,
    corsHeaders,
    sealed,
    audit,
  );
}

export async function handleRequest(request: Request, env: Env, deps: HandlerDeps = {}): Promise<Response> {
  const requestId = crypto.randomUUID();
  const audit = new AuditRecord(requestId, request.method, request.headers.get("cf-ray"));
  try {
    const response = await dispatchRequest(request, env, requestId, deps, audit);
    audit.emit(response.status);
    return response;
  } catch {
    // Never expose exception details (§11.4).
    const response = errorResponse(audit, "internal_error", "internal_error", requestId);
    audit.emit(response.status);
    return response;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
