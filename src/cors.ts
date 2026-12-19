// CORS policy (PROXY_V1 §11.2): exact origin only, no credentials, no "*",
// Vary: Origin on every response. /health never gets Access-Control-* headers.

import type { Route } from "./router";

const ALLOWED_REQUEST_HEADERS = new Set(["authorization", "content-type"]);

export type CorsKind = "pass" | "preflight" | "denied" | "not_found";

export interface CorsResult {
  kind: CorsKind;
  /** CORS response headers to merge; empty when denied/not found. */
  headers: Record<string, string>;
}

function preflightHeaders(allowedOrigin: string, route: Route): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": route.methods.join(", "),
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "600",
  };
}

/**
 * For OPTIONS: `pathRoute` is the exact path match (null -> 404). /health is
 * excluded from CORS, so OPTIONS /health is 404 as well.
 * For other methods: only the Origin header matters.
 */
export function evaluateCors(request: Request, allowedOrigin: string, pathRoute: Route | null): CorsResult {
  const origin = request.headers.get("origin");

  if (request.method.toUpperCase() === "OPTIONS") {
    if (pathRoute === null || pathRoute.id === "GET /health") return { kind: "not_found", headers: {} };
    if (origin !== null && origin !== allowedOrigin) return { kind: "denied", headers: {} };
    const requestedMethod = request.headers.get("access-control-request-method");
    if (requestedMethod !== null && !pathRoute.methods.includes(requestedMethod.toUpperCase())) {
      return { kind: "denied", headers: {} };
    }
    const requestedHeaders = request.headers.get("access-control-request-headers");
    if (requestedHeaders !== null) {
      const names = requestedHeaders
        .split(",")
        .map((name) => name.trim().toLowerCase())
        .filter((name) => name.length > 0);
      if (names.some((name) => !ALLOWED_REQUEST_HEADERS.has(name))) return { kind: "denied", headers: {} };
    }
    // A non-browser OPTIONS (no Origin) is not a preflight: allow it without
    // Access-Control-* headers.
    return { kind: "preflight", headers: origin === null ? {} : preflightHeaders(allowedOrigin, pathRoute) };
  }

  if (origin === null) return { kind: "pass", headers: {} };
  if (origin !== allowedOrigin) return { kind: "denied", headers: {} };
  return { kind: "pass", headers: { "Access-Control-Allow-Origin": allowedOrigin } };
}
