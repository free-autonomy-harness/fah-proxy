// Exact method+path routing (PROXY_V1 §10.1). No prefix matching, no
// passthrough: anything not in the table is 404, including trailing-slash
// variants (an empty URL segment never matches a template).
//
// Templates are whole segments only, e.g. "/v1/actions/variables/{name}";
// a captured segment is returned RAW (still percent-encoded) so the name
// pipeline (§6.2) can decode it exactly once itself.

export interface Route {
  readonly id: string;
  readonly path: string;
  readonly methods: readonly string[];
}

export interface RouteMatch {
  readonly route: Route;
  readonly params: Readonly<Record<string, string>>;
}

export const ROUTES: readonly Route[] = Object.freeze([
  Object.freeze({ id: "GET /health", path: "/health", methods: Object.freeze(["GET"]) }),
  Object.freeze({ id: "GET /v1/whoami", path: "/v1/whoami", methods: Object.freeze(["GET"]) }),
  Object.freeze({ id: "GET /v1/actions/variables", path: "/v1/actions/variables", methods: Object.freeze(["GET"]) }),
  Object.freeze({
    id: "GET /v1/actions/variables/{name}",
    path: "/v1/actions/variables/{name}",
    methods: Object.freeze(["GET"]),
  }),
  Object.freeze({ id: "GET /v1/actions/secrets", path: "/v1/actions/secrets", methods: Object.freeze(["GET"]) }),
  Object.freeze({
    id: "GET /v1/actions/secrets/public-key",
    path: "/v1/actions/secrets/public-key",
    methods: Object.freeze(["GET"]),
  }),
]);

interface CompiledRoute {
  route: Route;
  pattern: RegExp;
  paramNames: readonly string[];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function compile(route: Route): CompiledRoute {
  const paramNames: string[] = [];
  const segments = route.path
    .split("/")
    .slice(1)
    .map((segment) => {
      if (segment.startsWith("{") && segment.endsWith("}")) {
        paramNames.push(segment.slice(1, -1));
        return "([^/]+)";
      }
      return escapeRegExp(segment);
    });
  return { route, pattern: new RegExp(`^/${segments.join("/")}$`, "u"), paramNames };
}

const COMPILED: readonly CompiledRoute[] = ROUTES.map(compile);

/** Exact path match, independent of method (used by OPTIONS preflight). */
export function matchPath(pathname: string): Route | null {
  for (const entry of COMPILED) {
    if (entry.pattern.test(pathname)) return entry.route;
  }
  return null;
}

/** Exact method+path match. Unknown method on a known path is still 404. */
export function matchRoute(method: string, pathname: string): RouteMatch | null {
  const upper = method.toUpperCase();
  for (const entry of COMPILED) {
    if (!entry.route.methods.includes(upper)) continue;
    const match = entry.pattern.exec(pathname);
    if (match === null) continue;
    const params: Record<string, string> = {};
    for (let i = 0; i < entry.paramNames.length; i++) {
      params[entry.paramNames[i] as string] = match[i + 1] ?? "";
    }
    return { route: entry.route, params };
  }
  return null;
}
