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
  Object.freeze({
    id: "PUT /v1/actions/secrets/{name}",
    path: "/v1/actions/secrets/{name}",
    methods: Object.freeze(["PUT"]),
  }),
  Object.freeze({
    id: "DELETE /v1/actions/secrets/{name}",
    path: "/v1/actions/secrets/{name}",
    methods: Object.freeze(["DELETE"]),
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

/**
 * Merges routes that matched one path into the single Route preflight/CORS
 * sees: the first match in declaration order keeps `id`/`path` (its identity),
 * while `methods` is the union in declaration order. Several routes may share
 * one path -- one per method, literal or template -- and advertising only the
 * first one's methods would deny the others.
 */
function mergeRoutes(first: Route, rest: readonly Route[]): Route {
  const methods = new Set<string>(first.methods);
  for (const route of rest) {
    for (const method of route.methods) methods.add(method);
  }
  if (methods.size === first.methods.length) return first;
  return { id: first.id, path: first.path, methods: [...methods] };
}

export interface Router {
  readonly routes: readonly Route[];
  /**
   * Exact path match, independent of method (used by OPTIONS preflight and
   * CORS). An exact literal route wins over a template that happens to match
   * the same segment (e.g. "public-key" also matches {name}): preflight must
   * advertise only the methods of the resource that really lives at this path
   * (§11.2). Within each kind, routes sharing the path are merged: every
   * method served at that path is advertised, in declaration order.
   */
  matchPath(pathname: string): Route | null;
  /** Exact method+path match. Unknown method on a known path is still 404. */
  matchRoute(method: string, pathname: string): RouteMatch | null;
}

export function createRouter(routes: readonly Route[]): Router {
  const compiled: readonly CompiledRoute[] = routes.map(compile);
  return {
    routes,
    matchPath(pathname: string): Route | null {
      const literals = compiled.filter((entry) => entry.route.path === pathname);
      const literalFirst = literals[0]?.route;
      if (literalFirst !== undefined) {
        return mergeRoutes(literalFirst, literals.slice(1).map((entry) => entry.route));
      }
      const matches = compiled.filter((entry) => entry.pattern.test(pathname));
      const matchFirst = matches[0]?.route;
      if (matchFirst === undefined) return null;
      return mergeRoutes(matchFirst, matches.slice(1).map((entry) => entry.route));
    },
    matchRoute(method: string, pathname: string): RouteMatch | null {
      const upper = method.toUpperCase();
      // Declaration order is the tie-breaker: the first route that lists the
      // method and whose pattern matches wins, so duplicate method+path entries
      // resolve deterministically to the earliest one.
      for (const entry of compiled) {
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
    },
  };
}

const DEFAULT_ROUTER: Router = createRouter(ROUTES);

export function matchPath(pathname: string): Route | null {
  return DEFAULT_ROUTER.matchPath(pathname);
}

export function matchRoute(method: string, pathname: string): RouteMatch | null {
  return DEFAULT_ROUTER.matchRoute(method, pathname);
}
