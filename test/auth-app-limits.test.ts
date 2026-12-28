// Auth and App-layer GitHub calls use the bounded fetch (§11.3): a hanging or
// oversized response fails closed with the documented status mapping.

import { describe, expect, it } from "vitest";
import { authenticate } from "../src/auth";
import {
  AppAuthError,
  createInstallationIdProvider,
  createInstallationTokenProvider,
  mintInstallationToken,
  revokeInstallationToken,
} from "../src/github-app";
import { handleRequest } from "../src/index";
import { permissionsForCapability } from "../src/permissions";
import {
  TEST_ORG,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
  validConfig,
  createAppJwtForTest,
} from "./limits-helpers";

function hangingFetch(onCall?: (init?: RequestInit) => void): typeof fetch {
  return ((_input: string | URL | Request, init?: RequestInit) => {
    onCall?.(init);
    return new Promise<Response>((_resolve, reject) => {
      const signal = init?.signal;
      if (signal?.aborted) {
        reject(new DOMException("aborted", "AbortError"));
        return;
      }
      signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
    });
  }) as typeof fetch;
}

/** Body that never finishes; used to verify the timeout covers the body too. */
function stallingBodyFetch(status = 200): typeof fetch {
  return (async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("{"));
      },
    });
    return new Response(body, { status, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
}

describe("auth bounded GitHub fetch (§5.3, §5.4, §11.3)", () => {
  const config = validConfig();

  it("rejects a hanging GET /user with 401 after the timeout", async () => {
    let aborted = false;
    const result = await authenticate(
      bearerRequest(),
      config,
      hangingFetch((init) => {
        init?.signal?.addEventListener("abort", () => {
          aborted = true;
        });
      }),
      { timeoutMs: 10 },
    );
    expect(result).toMatchObject({ ok: false, status: 401, code: "unauthorized", reason: "unauthenticated" });
    expect(aborted).toBe(true);
  });

  it("rejects a hanging membership check with 403 after the timeout", async () => {
    let calls = 0;
    const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
      calls += 1;
      const path = new URL(String(input)).pathname;
      if (path === "/user") {
        return Promise.resolve(jsonResponse({ id: 1234567, login: "owner-login", type: "User" }));
      }
      // /members and /memberships both hang.
      return hangingFetch()(input, init);
    }) as typeof fetch;
    const result = await authenticate(bearerRequest(), config, fetchImpl, { timeoutMs: 10 });
    expect(result).toMatchObject({ ok: false, status: 403, code: "forbidden", reason: "not_org_admin" });
    expect(calls).toBe(2);
  });

  it("rejects an oversized /user body with 401", async () => {
    const body = new Uint8Array(2048).fill(0x20);
    const fetchImpl = (async () =>
      new Response(body, { status: 200, headers: { "Content-Type": "application/json" } })) as typeof fetch;
    const result = await authenticate(bearerRequest(), config, fetchImpl, { maxBytes: 128 });
    expect(result).toMatchObject({ ok: false, status: 401, code: "unauthorized" });
  });

  it("normal auth is byte-for-byte unchanged", async () => {
    const result = await authenticate(bearerRequest(), config, validConfigFetch(), { timeoutMs: 10_000, maxBytes: 1024 });
    expect(result).toEqual({ ok: true, user: { id: 1234567, login: "owner-login" } });
  });
});

function validConfigFetch(): typeof fetch {
  return (async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname;
    if (path === "/user") return jsonResponse({ id: 1234567, login: "owner-login", type: "User" });
    if (path.endsWith("/members/owner-login")) return new Response(null, { status: 204 });
    if (path.endsWith("/memberships/owner-login")) return jsonResponse({ state: "active", role: "admin" });
    return jsonResponse({ message: "unexpected" }, 404);
  }) as typeof fetch;
}

const READ = permissionsForCapability("secrets:read");

describe("App layer bounded GitHub fetch (§7.2, §7.3, §11.3)", () => {
  it("installation id: hanging fetch times out to upstream_error with a null status", async () => {
    const provider = createInstallationIdProvider({
      org: TEST_ORG,
      jwtProvider: createAppJwtForTest(),
      fetchImpl: hangingFetch(),
      limits: { timeoutMs: 10 },
    });
    const error = await provider.get().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AppAuthError);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBeNull();
  });

  it("installation id: a hanging body times out to upstream_error with status 200", async () => {
    const provider = createInstallationIdProvider({
      org: TEST_ORG,
      jwtProvider: createAppJwtForTest(),
      fetchImpl: stallingBodyFetch(200),
      limits: { timeoutMs: 10 },
    });
    const error = await provider.get().catch((caught: unknown) => caught);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBe(200);
  });

  it("installation id: an oversized body fails with upstream_error status 200", async () => {
    const fetchImpl = (async () =>
      new Response(new Uint8Array(2048).fill(0x20), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })) as typeof fetch;
    const provider = createInstallationIdProvider({
      org: TEST_ORG,
      jwtProvider: createAppJwtForTest(),
      fetchImpl,
      limits: { maxBytes: 128 },
    });
    const error = await provider.get().catch((caught: unknown) => caught);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBe(200);
  });

  it("mint: hanging fetch times out to upstream_error with a null status", async () => {
    const error = await mintInstallationToken({
      installationId: 424242,
      permissions: READ,
      jwtProvider: createAppJwtForTest(),
      fetchImpl: hangingFetch(),
      limits: { timeoutMs: 10 },
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AppAuthError);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBeNull();
  });

  it("mint: an oversized 201 body fails with upstream_error status 201 and revokes nothing", async () => {
    let revokes = 0;
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      if (init?.method === "DELETE" && path === "/installation/token") {
        revokes += 1;
        return new Response(null, { status: 204 });
      }
      return new Response(new Uint8Array(2048).fill(0x20), { status: 201 });
    }) as typeof fetch;
    const error = await mintInstallationToken({
      installationId: 424242,
      permissions: READ,
      jwtProvider: createAppJwtForTest(),
      fetchImpl,
      limits: { maxBytes: 128 },
    }).catch((caught: unknown) => caught);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBe(201);
    expect(revokes).toBe(0);
  });

  it("mint: a non-201 response without reading the body still maps its status", async () => {
    const fetchImpl = (async () => new Response("SECRET upstream detail", { status: 500 })) as typeof fetch;
    const error = await mintInstallationToken({
      installationId: 424242,
      permissions: READ,
      jwtProvider: createAppJwtForTest(),
      fetchImpl,
    }).catch((caught: unknown) => caught);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBe(500);
    expect(String(error)).not.toContain("SECRET");
  });

  it("revoke: hanging fetch times out to a failed outcome with a null status", async () => {
    const outcome = await revokeInstallationToken("test-installation-token", hangingFetch(), { timeoutMs: 10 });
    expect(outcome).toEqual({ ok: false, upstreamStatus: null });
  });

  it("token provider passes the fetch limits through to mint and revoke", async () => {
    let installationCalls = 0;
    const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/installation")) {
        installationCalls += 1;
        return Promise.resolve(jsonResponse({ id: 424242, account: { login: TEST_ORG, type: "Organization", id: 1 } }));
      }
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
      });
    }) as typeof fetch;
    const jwt = createAppJwtForTest();
    const provider = createInstallationTokenProvider({
      installationIdProvider: createInstallationIdProvider({
        org: TEST_ORG,
        jwtProvider: jwt,
        fetchImpl,
        limits: { timeoutMs: 10 },
      }),
      jwtProvider: jwt,
      fetchImpl,
      limits: { timeoutMs: 10 },
    });
    const error = await provider.get(READ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(AppAuthError);
    expect((error as AppAuthError).reason).toBe("upstream_error");
    expect((error as AppAuthError).upstreamStatus).toBeNull();
    expect(installationCalls).toBe(1);
    expect(await provider.dispose()).toEqual([]);
  });
});

describe("Worker-level timeout mapping (§11.3, §11.4)", () => {
  function env() {
    return validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
  }

  it("a hanging auth call answers 401 through handleRequest", async () => {
    const response = await handleRequest(bearerRequest("/v1/whoami"), env(), {
      fetchImpl: hangingFetch(),
      authFetchLimits: { timeoutMs: 10 },
    });
    expect(response.status).toBe(401);
    expect(((await response.json()) as { error: string }).error).toBe("unauthorized");
  });

  it("a hanging App installation call answers 502 upstream_error through handleRequest", async () => {
    const github = createGithubFetch({
      installation: () => new Promise<Response>(() => {}),
      upstream: () => jsonResponse({ total_count: 0, secrets: [] }),
    });
    const response = await handleRequest(bearerRequest("/v1/actions/secrets"), env(), {
      fetchImpl: github.fetchImpl,
      appFetchLimits: { timeoutMs: 10 },
    });
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });
});
