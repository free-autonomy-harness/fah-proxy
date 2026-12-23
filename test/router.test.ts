import { describe, expect, it } from "vitest";
import { ROUTES, createRouter, matchPath, matchRoute } from "../src/router";

describe("router (§10.1)", () => {
  it("matches exact method+path", () => {
    expect(matchRoute("GET", "/health")?.route.id).toBe("GET /health");
    expect(matchRoute("GET", "/v1/whoami")?.route.id).toBe("GET /v1/whoami");
    expect(matchRoute("get", "/v1/whoami")?.route.id).toBe("GET /v1/whoami");
    expect(matchRoute("GET", "/v1/actions/variables")?.route.id).toBe("GET /v1/actions/variables");
    expect(matchRoute("GET", "/v1/actions/secrets")?.route.id).toBe("GET /v1/actions/secrets");
    expect(matchRoute("GET", "/v1/actions/secrets/public-key")?.route.id).toBe("GET /v1/actions/secrets/public-key");
    expect(matchRoute("PUT", "/v1/actions/secrets/NVIDIA_API_KEY_1")?.route.id).toBe(
      "PUT /v1/actions/secrets/{name}",
    );
    expect(matchRoute("DELETE", "/v1/actions/secrets/NVIDIA_API_KEY_1")?.route.id).toBe(
      "DELETE /v1/actions/secrets/{name}",
    );
  });

  it("captures the name segment RAW (still percent-encoded)", () => {
    expect(matchRoute("GET", "/v1/actions/variables/nvidia_api_key_1")?.params).toEqual({
      name: "nvidia_api_key_1",
    });
    expect(matchRoute("GET", "/v1/actions/variables/%6eVIDIA_API_KEY_1")?.params).toEqual({
      name: "%6eVIDIA_API_KEY_1",
    });
    expect(matchRoute("GET", "/v1/actions/secrets/public-key")?.params).toEqual({});
  });

  it.each([
    ["POST", "/health"],
    ["PUT", "/v1/whoami"],
    ["DELETE", "/v1/whoami"],
    ["GET", "/v1/whoami/"],
    ["GET", "/health/"],
    ["GET", "/v1"],
    ["GET", "/v1/whoami/extra"],
    ["GET", "/v1/actions/variables/"],
    ["GET", "/v1/actions/variables/a/b"],
    ["GET", "/v1/actions/secrets/public-key/"],
    ["GET", "/v1/actions/secrets/NAME"], // no client GET of a secret by name in v1
    ["PUT", "/v1/actions/secrets"], // writes need a name segment
    ["DELETE", "/v1/actions/secrets"],
    ["POST", "/v1/actions/secrets/NAME"],
    ["PATCH", "/v1/actions/secrets/NAME"],
    ["POST", "/v1/actions/variables"],
    ["GET", "/repositories"],
    ["GET", "/orgs/free-autonomy-harness/actions/secrets"],
    ["GET", "/"],
    ["GET", "//v1/whoami"],
  ])("does not match %s %s", (method, path) => {
    expect(matchRoute(method, path)).toBeNull();
  });

  it("matchPath is method-independent (used by OPTIONS)", () => {
    expect(matchPath("/v1/whoami")?.id).toBe("GET /v1/whoami");
    expect(matchPath("/v1/actions/variables/ANY_NAME")?.id).toBe("GET /v1/actions/variables/{name}");
    expect(matchPath("/v1/whoami/")).toBeNull();
  });

  it("exposes exactly the PR3b spec routes", () => {
    expect(ROUTES.map((route) => route.id)).toEqual([
      "GET /health",
      "GET /v1/whoami",
      "GET /v1/actions/variables",
      "GET /v1/actions/variables/{name}",
      "GET /v1/actions/secrets",
      "GET /v1/actions/secrets/public-key",
      "PUT /v1/actions/secrets/{name}",
      "DELETE /v1/actions/secrets/{name}",
    ]);
  });

  it("merges the methods of routes sharing a path for preflight", () => {
    // PUT and DELETE share /v1/actions/secrets/{name}; both must be allowed.
    expect([...(matchPath("/v1/actions/secrets/NAME")?.methods ?? [])].sort()).toEqual(["DELETE", "PUT"]);
  });

  it("keeps a literal path ahead of a template that also matches it", () => {
    // "public-key" also matches {name}; preflight must not advertise PUT/DELETE.
    expect(matchPath("/v1/actions/secrets/public-key")?.methods).toEqual(["GET"]);
  });
});

describe("literal routes sharing a path (review nit #4)", () => {
  const shared = createRouter([
    { id: "GET /shared", path: "/shared", methods: ["GET"] },
    { id: "PUT /shared", path: "/shared", methods: ["PUT"] },
  ]);

  it("merges the methods of literal routes sharing a path", () => {
    // Before: the first literal entry won and PUT was never advertised.
    expect(shared.matchPath("/shared")?.methods).toEqual(["GET", "PUT"]);
  });

  it("matches the method-specific literal route for GET and PUT", () => {
    expect(shared.matchRoute("GET", "/shared")?.route.id).toBe("GET /shared");
    expect(shared.matchRoute("PUT", "/shared")?.route.id).toBe("PUT /shared");
    expect(shared.matchRoute("put", "/shared")?.route.id).toBe("PUT /shared");
  });

  it("keeps the 404 contract for a method no literal route serves", () => {
    expect(shared.matchRoute("DELETE", "/shared")).toBeNull();
    expect(shared.matchRoute("POST", "/shared")).toBeNull();
    // Preflight stays method-independent: the path itself is still known.
    expect(shared.matchPath("/shared")?.methods).toEqual(["GET", "PUT"]);
  });

  it("merges literal and template routes independently", () => {
    const mixed = createRouter([
      { id: "GET /things", path: "/things", methods: ["GET"] },
      { id: "GET /things/{id}", path: "/things/{id}", methods: ["GET"] },
      { id: "PUT /things/{id}", path: "/things/{id}", methods: ["PUT"] },
    ]);
    // Literal wins for its exact path and does not inherit template methods.
    expect(mixed.matchPath("/things")?.methods).toEqual(["GET"]);
    expect([...(mixed.matchPath("/things/x")?.methods ?? [])].sort()).toEqual(["GET", "PUT"]);
  });

  it("does not change the behavior of the shipped ROUTES", () => {
    expect(matchPath("/health")?.id).toBe("GET /health");
    expect(matchPath("/v1/whoami")?.methods).toEqual(["GET"]);
    expect(matchRoute("GET", "/health")?.route.id).toBe("GET /health");
    expect(matchRoute("GET", "/v1/whoami")?.params).toEqual({});
  });
});
