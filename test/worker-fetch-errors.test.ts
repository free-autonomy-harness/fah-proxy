// Unsolicited GitHub / network failures inside the Worker fetch are mapped to
// the documented status, never to an unhandled rejection.

import { describe, expect, it } from "vitest";
import { handleRequest } from "../src/index";
import {
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
  type GithubScript,
} from "./helpers";

function env() {
  return validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
}

function secretsFetch(script: GithubScript = {}) {
  return createGithubFetch({
    ...script,
    upstream: () => jsonResponse({ total_count: 0, secrets: [] }),
  });
}

function rejects(script: GithubScript = {}): GithubScript {
  return {
    ...script,
    user: () => {
      throw new Error("network down");
    },
  };
}

describe("unsolicited fetch failures (§11.4)", () => {
  it("a rejected auth fetch answers 401", async () => {
    const response = await handleRequest(bearerRequest("/v1/whoami"), env(), {
      fetchImpl: createGithubFetch(rejects()).fetchImpl,
    });
    expect(response.status).toBe(401);
    expect(((await response.json()) as { error: string }).error).toBe("unauthorized");
  });

  it("a rejected /installation fetch answers 502 upstream_error", async () => {
    const github = secretsFetch({
      installation: () => {
        throw new Error("network down");
      },
    });
    const response = await handleRequest(bearerRequest("/v1/actions/secrets"), env(), {
      fetchImpl: github.fetchImpl,
    });
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });

  it("a rejected mint fetch answers 502 upstream_error", async () => {
    const github = secretsFetch({
      mint: () => {
        throw new Error("network down");
      },
    });
    const response = await handleRequest(bearerRequest("/v1/actions/secrets"), env(), {
      fetchImpl: github.fetchImpl,
    });
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });

  it("a rejected revoke fetch never changes a successful response", async () => {
    const github = secretsFetch({
      revoke: () => {
        throw new Error("network down");
      },
    });
    const response = await handleRequest(bearerRequest("/v1/actions/secrets"), env(), {
      fetchImpl: github.fetchImpl,
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ secrets: [], count: 0 });
  });

  it("handles a synchronous throw from a non-compliant fetch in auth and App calls", async () => {
    const throwingFetch = (() => {
      throw new Error("sync boom");
    }) as typeof fetch;
    const authResponse = await handleRequest(bearerRequest("/v1/whoami"), env(), { fetchImpl: throwingFetch });
    expect(authResponse.status).toBe(401);

    // Auth succeeds through a normal fetch, then the App /installation call
    // hits the synchronous throw: it must map to 502, not escape handleRequest.
    const okAuth = createGithubFetch();
    const mixed = ((input: string | URL | Request, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      if (path === "/user" || path.includes("/members")) {
        return okAuth.fetchImpl(input, init);
      }
      throw new Error("sync boom in app fetch");
    }) as typeof fetch;
    const appResponse = await handleRequest(bearerRequest("/v1/actions/secrets"), env(), { fetchImpl: mixed });
    expect(appResponse.status).toBe(502);
    expect(((await appResponse.json()) as { error: string }).error).toBe("upstream_error");
  });
});
