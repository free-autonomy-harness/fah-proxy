// Exact method+path routing (PROXY_V1 §10.1). No prefix matching, no
// passthrough: anything not in the table is 404, including trailing-slash
// variants (an empty URL segment never matches a template).

export interface Route {
  readonly id: string;
  readonly path: string;
  readonly methods: readonly string[];
}

export const ROUTES: readonly Route[] = Object.freeze([
  Object.freeze({ id: "GET /health", path: "/health", methods: Object.freeze(["GET"]) }),
  Object.freeze({ id: "GET /v1/whoami", path: "/v1/whoami", methods: Object.freeze(["GET"]) }),
]);

/** Exact path match, independent of method (used by OPTIONS preflight). */
export function matchPath(pathname: string): Route | null {
  return ROUTES.find((route) => route.path === pathname) ?? null;
}

/** Exact method+path match. Unknown method on a known path is still 404. */
export function matchRoute(method: string, pathname: string): Route | null {
  const upper = method.toUpperCase();
  return ROUTES.find((route) => route.path === pathname && route.methods.includes(upper)) ?? null;
}
