import { describe, expect, it } from "vitest";
import { ROUTES, matchPath, matchRoute } from "../src/router";

describe("router (§10.1)", () => {
  it("matches exact method+path", () => {
    expect(matchRoute("GET", "/health")?.id).toBe("GET /health");
    expect(matchRoute("GET", "/v1/whoami")?.id).toBe("GET /v1/whoami");
    expect(matchRoute("get", "/v1/whoami")?.id).toBe("GET /v1/whoami");
  });

  it.each([
    ["POST", "/health"],
    ["PUT", "/v1/whoami"],
    ["DELETE", "/v1/whoami"],
    ["GET", "/v1/whoami/"],
    ["GET", "/health/"],
    ["GET", "/v1"],
    ["GET", "/v1/whoami/extra"],
    ["GET", "/v1/actions/variables"],
    ["GET", "/repositories"],
    ["GET", "/orgs/free-autonomy-harness/actions/secrets"],
    ["GET", "/"],
    ["GET", "//v1/whoami"],
  ])("does not match %s %s", (method, path) => {
    expect(matchRoute(method, path)).toBeNull();
  });

  it("matchPath is method-independent (used by OPTIONS)", () => {
    expect(matchPath("/v1/whoami")?.id).toBe("GET /v1/whoami");
    expect(matchPath("/v1/whoami/")).toBeNull();
  });

  it("PR1 exposes exactly the two spec routes", () => {
    expect(ROUTES.map((route) => route.id)).toEqual(["GET /health", "GET /v1/whoami"]);
  });
});
