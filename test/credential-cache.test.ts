// Cross-request App credential cache (PROXY_V1 §7.1, §7.2) and its
// invalidation on 401/404/mint errors. Before this fix every request created
// fresh providers, so /installation and the RSA JWT signature ran per request.

import { afterEach, describe, expect, it, vi } from "vitest";
import { AppCredentialStore } from "../src/app-credentials";
import { handleRequest } from "../src/index";
import {
  TEST_ORG,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
  type GithubScript,
} from "./helpers";

const SECRETS_PATH = `/orgs/${TEST_ORG}/actions/secrets`;
const INSTALLATION_PATH = `/orgs/${TEST_ORG}/installation`;

function env() {
  return validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
}

function secretsFetch(script: GithubScript = {}) {
  return createGithubFetch({
    ...script,
    upstream: (url) =>
      url.pathname === SECRETS_PATH ? jsonResponse({ total_count: 0, secrets: [] }) : jsonResponse({ message: "not found" }, 404),
  });
}

function callsTo(calls: Array<{ url: string; init?: RequestInit }>, path: string, method?: string): number {
  return calls.filter((call) => {
    if (new URL(call.url).pathname !== path) return false;
    if (method !== undefined && (call.init?.method ?? "GET") !== method) return false;
    return true;
  }).length;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("App credential cache across requests (§7.1, §7.2)", () => {
  it("two sequential /v1/actions/secrets requests make one installation call and sign one JWT", async () => {
    const github = secretsFetch();
    const envObj = env();
    const creds = new AppCredentialStore();
    const signSpy = vi.spyOn(SubtleCrypto.prototype, "sign");

    const first = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(first.status).toBe(200);
    const signsAfterFirst = signSpy.mock.calls.length;
    expect(signsAfterFirst).toBeGreaterThanOrEqual(1);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);

    const second = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(second.status).toBe(200);
    // Cached JWT: no new RSA signature on the second request.
    expect(signSpy.mock.calls.length).toBe(signsAfterFirst);
    // Cached installation id: still exactly one /installation call.
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);

    // Installation tokens are still per-request: minted and revoked twice.
    expect(callsTo(github.calls, "/app/installations/424242/access_tokens", "POST")).toBe(2);
    expect(callsTo(github.calls, "/installation/token", "DELETE")).toBe(2);
  });

  it("uses the shared isolate store by default across handleRequest calls", async () => {
    const github = secretsFetch();
    const envObj = env();
    // Same fetchImpl -> same store key, so the cache is shared without any
    // injected store, exactly like the deployed Worker module.
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl })).status,
    ).toBe(200);
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl })).status,
    ).toBe(200);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);
  });

  it("a 401 from the mint clears the cache and the next request re-signs the JWT and refetches installation", async () => {
    let mintStatus = 201;
    const github = secretsFetch({
      mint: () =>
        mintStatus === 201
          ? jsonResponse(
              { token: "test-installation-token-0123456789", expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString() },
              201,
            )
          : jsonResponse({ message: "bad credentials" }, mintStatus),
    });
    const envObj = env();
    const creds = new AppCredentialStore();
    const signSpy = vi.spyOn(SubtleCrypto.prototype, "sign");

    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    const signsAfterFirst = signSpy.mock.calls.length;
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);

    mintStatus = 401;
    const failed = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(failed.status).toBe(502);
    expect(((await failed.json()) as { error: string }).error).toBe("upstream_error");
    // The cached JWT was reused for the failing mint (no extra signature yet).
    expect(signSpy.mock.calls.length).toBe(signsAfterFirst);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);

    mintStatus = 201;
    const recovered = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(recovered.status).toBe(200);
    // 401 invalidated the JWT and the installation id: both are fresh now.
    expect(signSpy.mock.calls.length).toBe(signsAfterFirst + 1);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(2);
  });

  it("a 401 on /installation after the id cache expires clears the cache and refetches on the next request", async () => {
    let current = Date.UTC(2026, 11, 20, 0, 0, 0);
    const clock = {
      now: () => current,
      advance: (ms: number) => {
        current += ms;
      },
    };
    let installationStatus = 200;
    const github = secretsFetch({
      installation: () =>
        installationStatus === 200
          ? jsonResponse({ id: 424242, account: { login: TEST_ORG, type: "Organization", id: 1 } })
          : jsonResponse({ message: "bad credentials" }, installationStatus),
    });
    const envObj = env();
    const creds = new AppCredentialStore({ now: clock.now });
    const signSpy = vi.spyOn(SubtleCrypto.prototype, "sign");

    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);

    // The 1-hour installation-id cache expired; GitHub now answers 401.
    clock.advance(60 * 60 * 1000);
    installationStatus = 401;
    const failed = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(failed.status).toBe(502);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(2);
    expect(callsTo(github.calls, "/app/installations/424242/access_tokens", "POST")).toBe(1);

    // 401 must have dropped the id and the JWT even though the id was fresh
    // in the "set back inside the window" sense: the next request refetches.
    installationStatus = 200;
    const signsBeforeRecovery = signSpy.mock.calls.length;
    clock.advance(1000);
    const recovered = await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, {
      fetchImpl: github.fetchImpl,
      appCredentials: creds,
    });
    expect(recovered.status).toBe(200);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(3);
    expect(signSpy.mock.calls.length).toBeGreaterThan(signsBeforeRecovery);
  });

  it("a 404 on /installation clears the cached id and the next request refetches", async () => {
    let current = Date.UTC(2026, 11, 20, 0, 0, 0);
    const clock = {
      now: () => current,
      advance: (ms: number) => {
        current += ms;
      },
    };
    let installationStatus = 200;
    const github = secretsFetch({
      installation: () =>
        installationStatus === 200
          ? jsonResponse({ id: 424242, account: { login: TEST_ORG, type: "Organization", id: 1 } })
          : jsonResponse({ message: "not found" }, installationStatus),
    });
    const envObj = env();
    const creds = new AppCredentialStore({ now: clock.now });

    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    clock.advance(60 * 60 * 1000);
    installationStatus = 404;
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(502);
    installationStatus = 200;
    clock.advance(1000);
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(3);
  });

  it("a non-401 mint failure (500/network) also invalidates the cache", async () => {
    let mintStatus = 201;
    const github = secretsFetch({
      mint: () =>
        mintStatus === 201
          ? jsonResponse(
              { token: "test-installation-token-0123456789", expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString() },
              201,
            )
          : jsonResponse({ message: "server error" }, mintStatus),
    });
    const envObj = env();
    const creds = new AppCredentialStore();
    const signSpy = vi.spyOn(SubtleCrypto.prototype, "sign");

    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    const signsAfterFirst = signSpy.mock.calls.length;

    mintStatus = 500;
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(502);

    mintStatus = 201;
    expect(
      (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
    ).toBe(200);
    // Mint error invalidated the cache: fresh JWT and fresh /installation.
    expect(signSpy.mock.calls.length).toBe(signsAfterFirst + 1);
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(2);
  });

  it("keeps per-request tokens even when the credential cache is warm", async () => {
    const github = secretsFetch();
    const envObj = env();
    const creds = new AppCredentialStore();
    for (let i = 0; i < 3; i++) {
      expect(
        (await handleRequest(bearerRequest("/v1/actions/secrets"), envObj, { fetchImpl: github.fetchImpl, appCredentials: creds })).status,
      ).toBe(200);
    }
    expect(callsTo(github.calls, INSTALLATION_PATH)).toBe(1);
    expect(callsTo(github.calls, "/app/installations/424242/access_tokens", "POST")).toBe(3);
    expect(callsTo(github.calls, "/installation/token", "DELETE")).toBe(3);
  });
});
