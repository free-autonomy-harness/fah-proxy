import { describe, expect, it } from "vitest";
import { evaluateCors } from "../src/cors";
import { matchPath } from "../src/router";
import { TEST_ORIGIN } from "./helpers";

const whoami = matchPath("/v1/whoami");

function options(headers: Record<string, string> = {}, path = "/v1/whoami"): Request {
  return new Request(`https://proxy.example${path}`, { method: "OPTIONS", headers });
}

describe("evaluateCors: simple requests (§11.2)", () => {
  it("allows the exact origin and returns only ACAO (no credentials, no wildcard)", () => {
    const result = evaluateCors(new Request("https://proxy.example/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), TEST_ORIGIN, whoami);
    expect(result.kind).toBe("pass");
    expect(result.headers).toEqual({ "Access-Control-Allow-Origin": TEST_ORIGIN });
    expect(result.headers["Access-Control-Allow-Credentials"]).toBeUndefined();
  });

  it("denies a foreign origin without ACAO", () => {
    const result = evaluateCors(new Request("https://proxy.example/v1/whoami", { headers: { Origin: "https://evil.example" } }), TEST_ORIGIN, whoami);
    expect(result.kind).toBe("denied");
    expect(result.headers).toEqual({});
  });

  it("denies a slightly different origin (byte equality, no normalization)", () => {
    for (const origin of ["https://console.example.com:443", "https://console.example.com/", "http://console.example.com", "HTTPS://console.example.com"]) {
      const result = evaluateCors(new Request("https://proxy.example/v1/whoami", { headers: { Origin: origin } }), TEST_ORIGIN, whoami);
      expect(result.kind).toBe("denied");
    }
  });

  it("lets requests without Origin (curl) pass without CORS headers", () => {
    const result = evaluateCors(new Request("https://proxy.example/v1/whoami"), TEST_ORIGIN, whoami);
    expect(result).toEqual({ kind: "pass", headers: {} });
  });
});

describe("evaluateCors: preflight (§11.2)", () => {
  it("answers a valid preflight with the full header set", () => {
    const result = evaluateCors(
      options({ Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization, content-type" }),
      TEST_ORIGIN,
      whoami,
    );
    expect(result.kind).toBe("preflight");
    expect(result.headers).toEqual({
      "Access-Control-Allow-Origin": TEST_ORIGIN,
      "Access-Control-Allow-Methods": "GET",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "600",
    });
  });

  it("denies foreign origin without ACAO", () => {
    const result = evaluateCors(options({ Origin: "https://evil.example", "Access-Control-Request-Method": "GET" }), TEST_ORIGIN, whoami);
    expect(result).toEqual({ kind: "denied", headers: {} });
  });

  it("denies a method the route does not serve", () => {
    const result = evaluateCors(options({ Origin: TEST_ORIGIN, "Access-Control-Request-Method": "PUT" }), TEST_ORIGIN, whoami);
    expect(result.kind).toBe("denied");
  });

  it("denies request headers outside the allowlist", () => {
    const result = evaluateCors(
      options({ Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization, x-custom" }),
      TEST_ORIGIN,
      whoami,
    );
    expect(result.kind).toBe("denied");
  });

  it("is 404 for unknown paths and for /health", () => {
    expect(evaluateCors(options({ Origin: TEST_ORIGIN }, "/nope"), TEST_ORIGIN, matchPath("/nope"))).toEqual({ kind: "not_found", headers: {} });
    expect(evaluateCors(options({ Origin: TEST_ORIGIN }, "/health"), TEST_ORIGIN, matchPath("/health"))).toEqual({ kind: "not_found", headers: {} });
  });

  it("does not emit CORS headers for a non-browser OPTIONS (no Origin)", () => {
    const result = evaluateCors(options({ "Access-Control-Request-Method": "GET" }), TEST_ORIGIN, whoami);
    expect(result).toEqual({ kind: "preflight", headers: {} });
  });

  it("never emits Access-Control-Allow-Credentials or a wildcard", () => {
    const result = evaluateCors(options({ Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET" }), TEST_ORIGIN, whoami);
    expect(JSON.stringify(result.headers)).not.toContain("*");
    expect(result.headers["Access-Control-Allow-Credentials"]).toBeUndefined();
  });
});
