import { describe, expect, it } from "vitest";
import { ROUTES, matchPath, matchRoute } from "../src/router";

describe("router (§10.1)", () => {
  it("matches exact method+path", () => {
    expect(matchRoute("GET", "/health")?.route.id).toBe("GET /health");
    expect(matchRoute("GET", "/v1/whoami")?.route.id).toBe("GET /v1/whoami");
    expect(matchRoute("get", "/v1/whoami")?.route.id).toBe("GET /v1/whoami");
    expect(matchRoute("GET", "/v1/actions/variables")?.route.id).toBe("GET /v1/actions/variables");
    expect(matchRoute("GET", "/v1/actions/secrets")?.route.id).toBe("GET /v1/actions/secrets");
    expect(matchRoute("GET", "/v1/actions/secrets/public-key")?.route.id).toBe("GET /v1/actions/secrets/public-key");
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
    ["PUT", "/v1/actions/secrets/NAME"], // write routes arrive in PR3b
    ["DELETE", "/v1/actions/secrets/NAME"],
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

  it("exposes exactly the PR3a spec routes", () => {
    expect(ROUTES.map((route) => route.id)).toEqual([
      "GET /health",
      "GET /v1/whoami",
      "GET /v1/actions/variables",
      "GET /v1/actions/variables/{name}",
      "GET /v1/actions/secrets",
      "GET /v1/actions/secrets/public-key",
    ]);
  });
});
