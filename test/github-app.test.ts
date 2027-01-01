import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { GITHUB_API } from "../src/auth";
import { parsePemPrivateKey } from "../src/config";
import {
  AppAuthError,
  createAppJwtProvider,
  createInstallationIdProvider,
  createInstallationTokenProvider,
  mintInstallationToken,
  revokeInstallationToken,
  type AppJwtProvider,
  type RevokeOutcome,
} from "../src/github-app";
import {
  permissionsForCapability,
  type InstallationPermissions,
} from "../src/permissions";
import { jsonResponse } from "./helpers";
import { UPSTREAM_MAX_RESPONSE_BYTES } from "../src/upstream";

// ---------------------------------------------------------------------------
// Fixtures: one throwaway RSA keypair per test run (never committed key material).
// ---------------------------------------------------------------------------

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PKCS8_PEM = String(privateKey.export({ type: "pkcs8", format: "pem" }));
const PKCS1_PEM = String(privateKey.export({ type: "pkcs1", format: "pem" }));

function pkcs8Der(pem: string): Uint8Array {
  const parsed = parsePemPrivateKey(pem);
  if (parsed === null) throw new Error("fixture key did not parse");
  return parsed.pkcs8;
}

const PKCS8_DER = pkcs8Der(PKCS8_PEM);
const PKCS1_WRAPPED_DER = pkcs8Der(PKCS1_PEM);

const APP_ID = "123456";
const ORG = "free-autonomy-harness";
const START_MS = Date.UTC(2026, 11, 19, 12, 0, 0);
// Deliberately not shaped like a real credential.
const TOKEN_CANARY = "installation-token-canary-0123456789";

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

function fakeClock(startMs = START_MS) {
  let current = startMs;
  return {
    now: (): number => current,
    advance(ms: number): void {
      current += ms;
    },
    set(ms: number): void {
      current = ms;
    },
  };
}

type Clock = ReturnType<typeof fakeClock>;

interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(error: unknown): void;
}

/** A promise the test resolves by hand, to hold an in-flight mint open. */
function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function b64urlToBytes(segment: string): Uint8Array {
  const padded = segment.replace(/-/gu, "+").replace(/_/gu, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function splitJwt(jwt: string): { header: string; payload: string; signature: string } {
  const [header, payload, signature] = jwt.split(".");
  if (!header || !payload || !signature) throw new Error("malformed JWT fixture");
  return { header, payload, signature };
}

function decodeSegment(segment: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(segment))) as Record<string, unknown>;
}

function claimsOf(jwt: string): Record<string, unknown> {
  return decodeSegment(splitJwt(jwt).payload);
}

async function verifyJwtSignature(jwt: string): Promise<boolean> {
  const { header, payload, signature } = splitJwt(jwt);
  const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
  const key = await crypto.subtle.importKey(
    "spki",
    spki,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlToBytes(signature),
    new TextEncoder().encode(`${header}.${payload}`),
  );
}

function jwtProvider(overrides: { appId?: string; privateKeyPkcs8?: Uint8Array; now?: () => number } = {}): AppJwtProvider {
  return createAppJwtProvider({
    appId: overrides.appId ?? APP_ID,
    privateKeyPkcs8: overrides.privateKeyPkcs8 ?? PKCS8_DER,
    now: overrides.now,
  });
}

interface AppFetchScript {
  installation?: (call: number) => Response | Promise<Response>;
  mint?: (call: number) => Response | Promise<Response>;
  revoke?: (call: number) => Response | Promise<Response>;
}

interface RecordedCall {
  url: string;
  method: string;
  headers: Headers;
  body: string | null;
  redirect: RequestInit["redirect"];
}

interface AppFetch {
  fetchImpl: typeof fetch;
  calls: RecordedCall[];
  installationCalls(): number;
  mintCalls(): number;
  revokeCalls(): number;
}

function createAppFetch(script: AppFetchScript = {}, clock: Clock = fakeClock()): AppFetch {
  const calls: RecordedCall[] = [];
  const counts = { installation: 0, mint: 0, revoke: 0 };

  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    calls.push({
      url: request.url,
      method: request.method,
      headers: request.headers,
      body: typeof init?.body === "string" ? init.body : null,
      redirect: init?.redirect,
    });
    const path = new URL(request.url).pathname;

    if (path === `/orgs/${ORG}/installation`) {
      counts.installation += 1;
      if (script.installation) return script.installation(counts.installation);
      return jsonResponse({ id: 99, account: { login: ORG, type: "Organization", id: 7 } });
    }
    if (path === "/app/installations/99/access_tokens") {
      counts.mint += 1;
      if (script.mint) return script.mint(counts.mint);
      return jsonResponse(
        { token: TOKEN_CANARY, expires_at: new Date(clock.now() + 3_600_000).toISOString() },
        201,
      );
    }
    if (path === "/installation/token") {
      counts.revoke += 1;
      if (script.revoke) return script.revoke(counts.revoke);
      return new Response(null, { status: 204 });
    }
    return jsonResponse({ message: "unexpected path" }, 404);
  }) as typeof fetch;

  return {
    fetchImpl,
    calls,
    installationCalls: () => counts.installation,
    mintCalls: () => counts.mint,
    revokeCalls: () => counts.revoke,
  };
}

async function captureConsole(run: () => Promise<void>): Promise<string> {
  const captured: string[] = [];
  const originals = { log: console.log, warn: console.warn, error: console.error, info: console.info, debug: console.debug };
  for (const name of ["log", "warn", "error", "info", "debug"] as const) {
    console[name] = (...args: unknown[]) => {
      captured.push(args.map((arg) => (typeof arg === "string" ? arg : JSON.stringify(arg))).join(" "));
    };
  }
  try {
    await run();
  } finally {
    for (const name of ["log", "warn", "error", "info", "debug"] as const) console[name] = originals[name];
  }
  return captured.join("\n");
}

function expectAppAuthError(error: unknown, reason: string, upstreamStatus: number | null): void {
  expect(error).toBeInstanceOf(AppAuthError);
  expect((error as AppAuthError).reason).toBe(reason);
  expect((error as AppAuthError).upstreamStatus).toBe(upstreamStatus);
}

// ---------------------------------------------------------------------------
// §7.1 App JWT.
// ---------------------------------------------------------------------------

describe("App JWT (§7.1)", () => {
  it("has an RS256/JWT header and exactly iss/iat/exp - no aud", async () => {
    const provider = jwtProvider({ now: fakeClock().now });
    const jwt = await provider.get();
    expect(decodeSegment(splitJwt(jwt).header)).toEqual({ alg: "RS256", typ: "JWT" });

    const claims = claimsOf(jwt);
    const nowSeconds = Math.floor(START_MS / 1000);
    expect(claims).toEqual({ iss: APP_ID, iat: nowSeconds - 60, exp: nowSeconds + 540 });
    expect(claims).not.toHaveProperty("aud");
    expect(Object.keys(claims).sort()).toEqual(["exp", "iat", "iss"]);
    expect((claims.exp as number) - (claims.iat as number)).toBe(600);
    expect((claims.exp as number) * 1000).toBeGreaterThan(START_MS);
  });

  it("signs with RS256 that verifies against the App public key", async () => {
    const jwt = await jwtProvider().get();
    expect(await verifyJwtSignature(jwt)).toBe(true);

    const tampered = `${splitJwt(jwt).header}.${splitJwt(jwt).payload}.${splitJwt(jwt).signature.slice(0, -4)}AAAA`;
    expect(await verifyJwtSignature(tampered)).toBe(false);
  });

  it("produces the same public key from PKCS#8 and the GitHub PKCS#1 fixture", async () => {
    // Fixed clock: both providers must produce identical claims (a real
    // Date.now() could cross a second boundary between the two calls).
    const now = fakeClock(START_MS).now;
    const fromPkcs8 = await jwtProvider({ privateKeyPkcs8: PKCS8_DER, now }).get();
    const fromPkcs1 = await jwtProvider({ privateKeyPkcs8: PKCS1_WRAPPED_DER, now }).get();
    expect(await verifyJwtSignature(fromPkcs8)).toBe(true);
    expect(await verifyJwtSignature(fromPkcs1)).toBe(true);
    expect(claimsOf(fromPkcs8)).toEqual(claimsOf(fromPkcs1));
  });

  it("reuses one JWT for at most 8 minutes", async () => {
    const clock = fakeClock();
    const provider = jwtProvider({ now: clock.now });
    const first = await provider.get();
    const firstIat = claimsOf(first).iat;

    clock.advance(8 * 60 * 1000 - 1);
    expect(await provider.get()).toBe(first);
    expect(claimsOf(await provider.get()).iat).toBe(firstIat);

    clock.advance(1);
    const second = await provider.get();
    expect(second).not.toBe(first);
    expect(claimsOf(second).iat).toBe((firstIat as number) + 8 * 60);
  });

  it("maps an unimportable key to config_invalid without leaking key material", async () => {
    const provider = jwtProvider({ privateKeyPkcs8: new Uint8Array([1, 2, 3, 4]) });
    const error = await provider.get().catch((caught: unknown) => caught);
    expectAppAuthError(error, "config_invalid", null);
    expect(String(error)).not.toContain("1,2,3,4");
  });
});

// ---------------------------------------------------------------------------
// §7.2 Installation id.
// ---------------------------------------------------------------------------

describe("installation id (§7.2)", () => {
  it("GETs /orgs/{org}/installation with the App JWT and returns the id", async () => {
    const app = createAppFetch();
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    expect(await provider.get()).toBe(99);
    expect(app.calls).toHaveLength(1);
    const call = app.calls[0]!;
    expect(call.url).toBe(`${GITHUB_API}/orgs/${ORG}/installation`);
    expect(call.method).toBe("GET");
    expect(call.headers.get("authorization")).toMatch(/^Bearer [^.]+\.[^.]+\.[^.]+$/);
    expect(call.redirect).toBe("manual");
  });

  it("accepts a case-insensitive account login but requires an Organization account", async () => {
    const app = createAppFetch({
      installation: () =>
        jsonResponse({ id: 99, account: { login: ORG.toUpperCase(), type: "Organization", id: 7 } }),
    });
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    expect(await provider.get()).toBe(99);
  });

  it("caches the id for at most one hour", async () => {
    const clock = fakeClock();
    const app = createAppFetch({}, clock);
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl, now: clock.now });

    expect(await provider.get()).toBe(99);
    clock.advance(60 * 60 * 1000 - 1);
    expect(await provider.get()).toBe(99);
    expect(app.installationCalls()).toBe(1);

    clock.advance(1);
    expect(await provider.get()).toBe(99);
    expect(app.installationCalls()).toBe(2);
  });

  it.each([
    ["foreign account login", { id: 99, account: { login: "other-org", type: "Organization", id: 7 } }],
    ["user account", { id: 99, account: { login: ORG, type: "User", id: 7 } }],
    ["string account id", { id: 99, account: { login: ORG, type: "Organization", id: "7" } }],
    ["missing account", { id: 99 }],
    ["string installation id", { id: "99", account: { login: ORG, type: "Organization", id: 7 } }],
    ["zero installation id", { id: 0, account: { login: ORG, type: "Organization", id: 7 } }],
    ["null body", null],
  ])("rejects %s with a generic upstream error", async (_label, body) => {
    const app = createAppFetch({ installation: () => jsonResponse(body) });
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    const error = await provider.get().catch((caught: unknown) => caught);
    expectAppAuthError(error, "upstream_error", 200);
  });

  it.each([401, 403, 404, 500])("maps an installation %i response to upstream_error", async (status) => {
    const app = createAppFetch({ installation: () => jsonResponse({ message: "SECRET upstream detail" }, status) });
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    const error = await provider.get().catch((caught: unknown) => caught);
    expectAppAuthError(error, "upstream_error", status);
    expect(String(error)).not.toContain("SECRET upstream detail");
  });

  it("maps a network failure to upstream_error with a null status", async () => {
    const app = createAppFetch({
      installation: () => {
        throw new Error("network SECRET detail");
      },
    });
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    const error = await provider.get().catch((caught: unknown) => caught);
    expectAppAuthError(error, "upstream_error", null);
    expect(String(error)).not.toContain("SECRET");
  });

  it.each([401, 404])("clears the cached id on %i so it is never reused", async (status) => {
    const clock = fakeClock();
    let installationResponse = (): Response =>
      jsonResponse({ id: 99, account: { login: ORG, type: "Organization", id: 7 } });
    const app = createAppFetch({ installation: () => installationResponse() }, clock);
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl, now: clock.now });

    expect(await provider.get()).toBe(99);
    clock.advance(60 * 60 * 1000); // cache expired, forced refetch
    installationResponse = () => jsonResponse({ message: "unauthorized" }, status);
    await expect(provider.get()).rejects.toMatchObject({ reason: "upstream_error", upstreamStatus: status });

    // Back inside the original cache window: without the clear the stale id
    // would be served again; with the clear a fresh request is made.
    clock.set(START_MS + 30 * 60 * 1000);
    installationResponse = () => jsonResponse({ id: 99, account: { login: ORG, type: "Organization", id: 7 } });
    expect(await provider.get()).toBe(99);
    expect(app.installationCalls()).toBe(3);
  });

  it("clear() drops the cached id", async () => {
    const app = createAppFetch();
    const provider = createInstallationIdProvider({ org: ORG, jwtProvider: jwtProvider(), fetchImpl: app.fetchImpl });
    await provider.get();
    provider.clear();
    await provider.get();
    expect(app.installationCalls()).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// §7.3/§7.4 Installation token.
// ---------------------------------------------------------------------------

const SECRETS_READ = permissionsForCapability("secrets:read");

function mintOptions(overrides: Partial<Parameters<typeof mintInstallationToken>[0]> = {}) {
  return {
    installationId: 99,
    permissions: SECRETS_READ,
    jwtProvider: jwtProvider(),
    ...overrides,
  };
}

describe("installation token mint (§7.3, §7.4)", () => {
  it("POSTs only the downscoped permissions - no TTL, no repositories", async () => {
    const clock = fakeClock();
    const app = createAppFetch({}, clock);
    const minted = await mintInstallationToken(
      mintOptions({ jwtProvider: jwtProvider({ now: clock.now }), fetchImpl: app.fetchImpl, now: clock.now }),
    );

    expect(minted.token).toBe(TOKEN_CANARY);
    expect(minted.expiresAtMs).toBe(START_MS + 3_600_000);

    const call = app.calls.at(-1)!;
    expect(call.url).toBe(`${GITHUB_API}/app/installations/99/access_tokens`);
    expect(call.method).toBe("POST");
    expect(call.redirect).toBe("manual");
    expect(call.headers.get("authorization")).toMatch(/^Bearer [^.]+\.[^.]+\.[^.]+$/);
    expect(call.headers.get("content-type")).toBe("application/json");

    const body = JSON.parse(call.body ?? "{}") as Record<string, unknown>;
    expect(body).toEqual({ permissions: { metadata: "read", organization_secrets: "read" } });
    expect(Object.keys(body)).toEqual(["permissions"]);
    expect(body).not.toHaveProperty("expires_at");
    expect(body).not.toHaveProperty("repositories");
    expect(body).not.toHaveProperty("repository_ids");
  });

  it("retries exactly once when expires_at is under a minute away", async () => {
    const clock = fakeClock();
    const app = createAppFetch(
      {
        mint: (call) =>
          jsonResponse(
            {
              token: `short-lived-${call}`,
              expires_at: new Date(clock.now() + (call === 1 ? 30_000 : 3_600_000)).toISOString(),
            },
            201,
          ),
      },
      clock,
    );
    const minted = await mintInstallationToken(mintOptions({ fetchImpl: app.fetchImpl, now: clock.now }));
    expect(minted.token).toBe("short-lived-2");
    expect(app.mintCalls()).toBe(2);
    // The unusable first token was revoked best-effort instead of leaked.
    expect(app.revokeCalls()).toBe(1);
  });

  it("fails after one retry when the token is always short-lived", async () => {
    const clock = fakeClock();
    const app = createAppFetch(
      {
        mint: () =>
          jsonResponse({ token: TOKEN_CANARY, expires_at: new Date(clock.now() + 30_000).toISOString() }, 201),
      },
      clock,
    );
    const error = await mintInstallationToken(mintOptions({ fetchImpl: app.fetchImpl, now: clock.now })).catch(
      (caught: unknown) => caught,
    );
    expectAppAuthError(error, "upstream_error", 201);
    expect(app.mintCalls()).toBe(2);
    expect(app.revokeCalls()).toBe(2);
  });

  it.each([401, 403, 404, 422, 500])("maps a mint %i response to upstream_error without leaking the body", async (status) => {
    const app = createAppFetch({
      mint: () => jsonResponse({ message: "SECRET upstream detail", documentation_url: "https://docs" }, status),
    });
    const error = await mintInstallationToken(mintOptions({ fetchImpl: app.fetchImpl })).catch(
      (caught: unknown) => caught,
    );
    expectAppAuthError(error, "upstream_error", status);
    expect(String(error)).not.toContain("SECRET upstream detail");
    expect(String(error)).not.toContain("documentation_url");
  });

  it.each([
    ["missing token", { expires_at: new Date(START_MS + 3_600_000).toISOString() }, 0],
    ["empty token", { token: "", expires_at: new Date(START_MS + 3_600_000).toISOString() }, 0],
    ["missing expires_at", { token: TOKEN_CANARY }, 1],
    ["unparseable expires_at", { token: TOKEN_CANARY, expires_at: "soon" }, 1],
  ])("rejects a malformed mint body (%s)", async (_label, body, expectedRevokes) => {
    const app = createAppFetch({ mint: () => jsonResponse(body, 201) });
    const error = await mintInstallationToken(mintOptions({ fetchImpl: app.fetchImpl })).catch(
      (caught: unknown) => caught,
    );
    expectAppAuthError(error, "upstream_error", 201);
    // A token that was read but is unusable is revoked best-effort.
    expect(app.revokeCalls()).toBe(expectedRevokes);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1])(
    "refuses an invalid installation id (%s) before any request",
    async (installationId) => {
      const app = createAppFetch();
      const error = await mintInstallationToken(mintOptions({ installationId, fetchImpl: app.fetchImpl })).catch(
        (caught: unknown) => caught,
      );
      expectAppAuthError(error, "internal_error", null);
      expect(app.calls).toHaveLength(0);
    },
  );

  it("reports a failed revoke of a discarded near-expiry token", async () => {
    const clock = fakeClock();
    const app = createAppFetch(
      {
        mint: () =>
          jsonResponse({ token: TOKEN_CANARY, expires_at: new Date(clock.now() + 30_000).toISOString() }, 201),
        revoke: () => jsonResponse({ message: "SECRET upstream detail" }, 500),
      },
      clock,
    );
    const failures: RevokeOutcome[] = [];
    const error = await mintInstallationToken(
      mintOptions({ fetchImpl: app.fetchImpl, now: clock.now, onRevokeFailure: (outcome) => failures.push(outcome) }),
    ).catch((caught: unknown) => caught);
    expectAppAuthError(error, "upstream_error", 201);
    expect(app.revokeCalls()).toBe(2);
    expect(failures).toEqual([
      { ok: false, upstreamStatus: 500 },
      { ok: false, upstreamStatus: 500 },
    ]);
  });

  it("maps a network failure to upstream_error with a null status", async () => {
    const app = createAppFetch({
      mint: () => {
        throw new Error("network SECRET detail");
      },
    });
    const error = await mintInstallationToken(mintOptions({ fetchImpl: app.fetchImpl })).catch(
      (caught: unknown) => caught,
    );
    expectAppAuthError(error, "upstream_error", null);
  });

  it("refuses an invalid permission set before any request", async () => {
    const app = createAppFetch();
    const invalid = { metadata: "read" } as unknown as InstallationPermissions;
    const error = await mintInstallationToken(mintOptions({ permissions: invalid, fetchImpl: app.fetchImpl })).catch(
      (caught: unknown) => caught,
    );
    expectAppAuthError(error, "internal_error", null);
    expect(app.calls).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Per-request token holder and revoke (§7.3).
// ---------------------------------------------------------------------------

function createProvider(
  script: AppFetchScript = {},
  clock: Clock = fakeClock(),
): {
  app: AppFetch;
  provider: ReturnType<typeof createInstallationTokenProvider>;
  failures: RevokeOutcome[];
  clock: Clock;
} {
  const app = createAppFetch(script, clock);
  const failures: RevokeOutcome[] = [];
  const jwt = jwtProvider({ now: clock.now });
  const provider = createInstallationTokenProvider({
    installationIdProvider: createInstallationIdProvider({
      org: ORG,
      jwtProvider: jwt,
      fetchImpl: app.fetchImpl,
      now: clock.now,
    }),
    jwtProvider: jwt,
    fetchImpl: app.fetchImpl,
    now: clock.now,
    onRevokeFailure: (outcome) => failures.push(outcome),
  });
  return { app, provider, failures, clock };
}

describe("per-request installation token (§7.3)", () => {
  it("reuses a token only while it has at least 60 seconds left", async () => {
    const { app, provider, clock } = createProvider();
    expect(await provider.get(SECRETS_READ)).toBe(TOKEN_CANARY);
    expect(app.mintCalls()).toBe(1);

    clock.advance(3_600_000 - 60_000); // exactly 60s left: still acceptable
    expect(await provider.get(SECRETS_READ)).toBe(TOKEN_CANARY);
    expect(app.mintCalls()).toBe(1);

    clock.advance(1); // now under 60s: mint again
    expect(await provider.get(SECRETS_READ)).toBe(TOKEN_CANARY);
    expect(app.mintCalls()).toBe(2);
  });

  it("mints once for concurrent get() with the same permission set", async () => {
    const { app, provider } = createProvider();
    const [first, second] = await Promise.all([provider.get(SECRETS_READ), provider.get(SECRETS_READ)]);
    expect(first).toBe(TOKEN_CANARY);
    expect(second).toBe(TOKEN_CANARY);
    // One shared mint: no token can be overwritten in the holder and leaked.
    expect(app.mintCalls()).toBe(1);
    expect(await provider.dispose()).toEqual([{ ok: true, upstreamStatus: 204 }]);
    expect(app.revokeCalls()).toBe(1);
  });

  it("rejects an invalid permission set before any fetch", async () => {
    const { app, provider } = createProvider();
    const invalid = { metadata: "read" } as unknown as InstallationPermissions;
    const error = await provider.get(invalid).catch((caught: unknown) => caught);
    expectAppAuthError(error, "internal_error", null);
    expect(app.calls).toHaveLength(0);
  });

  it("never shares a token between different permission sets", async () => {
    const { app, provider } = createProvider();
    await provider.get(permissionsForCapability("variables:read"));
    await provider.get(permissionsForCapability("secrets:write"));
    expect(app.mintCalls()).toBe(2);
    const bodies = app.calls.filter((call) => call.method === "POST").map((call) => JSON.parse(call.body ?? "{}"));
    expect(bodies).toEqual([
      { permissions: { metadata: "read", organization_actions_variables: "read" } },
      { permissions: { metadata: "read", organization_secrets: "write" } },
    ]);
  });

  it("revokes every minted token on dispose, exactly once", async () => {
    const { app, provider } = createProvider();
    await provider.get(permissionsForCapability("variables:read"));
    await provider.get(permissionsForCapability("secrets:read"));

    const outcomes = await provider.dispose();
    expect(outcomes).toEqual([
      { ok: true, upstreamStatus: 204 },
      { ok: true, upstreamStatus: 204 },
    ]);
    const revokes = app.calls.filter((call) => call.url === `${GITHUB_API}/installation/token`);
    expect(revokes).toHaveLength(2);
    for (const call of revokes) {
      expect(call.method).toBe("DELETE");
      expect(call.redirect).toBe("manual");
      expect(call.headers.get("authorization")).toBe(`Bearer ${TOKEN_CANARY}`);
    }

    expect(await provider.dispose()).toEqual([]);
    expect(app.revokeCalls()).toBe(2);
  });

  it("closes the holder on dispose: get() rejects instead of minting again", async () => {
    const { app, provider } = createProvider();
    await provider.get(SECRETS_READ);
    await provider.dispose();
    const error = await provider.get(SECRETS_READ).catch((caught: unknown) => caught);
    expectAppAuthError(error, "internal_error", null);
    expect(app.mintCalls()).toBe(1);
  });

  it("reports a failed revoke without throwing or changing the token result", async () => {
    const { provider, failures } = createProvider({
      revoke: () => jsonResponse({ message: "SECRET upstream detail" }, 500),
    });
    expect(await provider.get(SECRETS_READ)).toBe(TOKEN_CANARY);
    const outcomes = await provider.dispose();
    expect(outcomes).toEqual([{ ok: false, upstreamStatus: 500 }]);
    expect(failures).toEqual([{ ok: false, upstreamStatus: 500 }]);
  });

  it("reports a network revoke failure with a null upstream status", async () => {
    const { provider, failures } = createProvider({
      revoke: () => {
        throw new Error("network SECRET detail");
      },
    });
    await provider.get(SECRETS_READ);
    expect(await provider.dispose()).toEqual([{ ok: false, upstreamStatus: null }]);
    expect(failures).toEqual([{ ok: false, upstreamStatus: null }]);
  });

  it("never rejects dispose() when the revoke-failure callback throws", async () => {
    const clock = fakeClock();
    const app = createAppFetch({ revoke: () => jsonResponse({}, 500) }, clock);
    const jwt = jwtProvider({ now: clock.now });
    const provider = createInstallationTokenProvider({
      installationIdProvider: createInstallationIdProvider({
        org: ORG,
        jwtProvider: jwt,
        fetchImpl: app.fetchImpl,
        now: clock.now,
      }),
      jwtProvider: jwt,
      fetchImpl: app.fetchImpl,
      now: clock.now,
      onRevokeFailure: () => {
        throw new Error("callback SECRET detail");
      },
    });
    await provider.get(SECRETS_READ);
    await expect(provider.dispose()).resolves.toEqual([{ ok: false, upstreamStatus: 500 }]);
  });

  it("treats a non-204 revoke response as a failure", async () => {
    const { provider, failures } = createProvider({ revoke: () => jsonResponse({}, 200) });
    await provider.get(SECRETS_READ);
    expect(await provider.dispose()).toEqual([{ ok: false, upstreamStatus: 200 }]);
    expect(failures).toHaveLength(1);
  });

  it("waits for an in-flight mint on dispose and revokes its token exactly once", async () => {
    const mintStarted = deferred<void>();
    const mintGate = deferred<Response>();
    const { app, provider } = createProvider({
      mint: () => {
        mintStarted.resolve();
        return mintGate.promise;
      },
    });
    const first = provider.get(SECRETS_READ);
    const second = provider.get(SECRETS_READ); // shares the same mint
    await mintStarted.promise;

    // dispose() starts while the mint is still in flight.
    const disposing = provider.dispose();
    mintGate.resolve(
      jsonResponse({ token: TOKEN_CANARY, expires_at: new Date(START_MS + 3_600_000).toISOString() }, 201),
    );

    // No caller is handed the token after dispose() started...
    const errors = await Promise.all([first, second].map((get) => get.catch((caught: unknown) => caught)));
    for (const error of errors) expectAppAuthError(error, "internal_error", null);
    // ...but dispose() waited for it and revoked it exactly once.
    expect(await disposing).toEqual([{ ok: true, upstreamStatus: 204 }]);
    expect(app.revokeCalls()).toBe(1);
    // Nothing is left in the cache: a second dispose has nothing to revoke.
    expect(await provider.dispose()).toEqual([]);
    expect(app.revokeCalls()).toBe(1);
  });

  it("settles dispose when the in-flight mint fails", async () => {
    const mintStarted = deferred<void>();
    const mintGate = deferred<Response>();
    const { provider } = createProvider({
      mint: () => {
        mintStarted.resolve();
        return mintGate.promise;
      },
    });
    const getting = provider.get(SECRETS_READ);
    await mintStarted.promise;
    const disposing = provider.dispose();
    mintGate.reject(new Error("network SECRET detail"));

    const error = await getting.catch((caught: unknown) => caught);
    expectAppAuthError(error, "upstream_error", null);
    // The mint error belongs to get(); dispose() resolves with no revoke.
    expect(await disposing).toEqual([]);
    // The holder stays closed after the failed mint.
    const after = await provider.get(SECRETS_READ).catch((caught: unknown) => caught);
    expectAppAuthError(after, "internal_error", null);
  });

  it("is idempotent for repeated and concurrent dispose calls", async () => {
    const { app, provider } = createProvider();
    await provider.get(SECRETS_READ);
    const [first, second] = await Promise.all([provider.dispose(), provider.dispose()]);
    expect(first).toEqual([{ ok: true, upstreamStatus: 204 }]);
    expect(second).toEqual([]);
    expect(app.revokeCalls()).toBe(1);

    expect(await provider.dispose()).toEqual([]);
    expect(app.revokeCalls()).toBe(1);
  });

  it("rejects get() as soon as dispose starts, before the revoke finishes", async () => {
    const revokeGate = deferred<Response>();
    const { provider } = createProvider({ revoke: () => revokeGate.promise });
    await provider.get(SECRETS_READ);

    const disposing = provider.dispose();
    const error = await provider.get(SECRETS_READ).catch((caught: unknown) => caught);
    expectAppAuthError(error, "internal_error", null);

    revokeGate.resolve(new Response(null, { status: 204 }));
    expect(await disposing).toEqual([{ ok: true, upstreamStatus: 204 }]);
  });
});

describe("revoke (§7.3)", () => {
  it("DELETEs /installation/token with the token and expects 204", async () => {
    const app = createAppFetch();
    expect(await revokeInstallationToken(TOKEN_CANARY, app.fetchImpl)).toEqual({ ok: true, upstreamStatus: 204 });
    const call = app.calls[0]!;
    expect(call.url).toBe(`${GITHUB_API}/installation/token`);
    expect(call.method).toBe("DELETE");
    expect(call.headers.get("authorization")).toBe(`Bearer ${TOKEN_CANARY}`);
    expect(call.redirect).toBe("manual");
    expect(call.body).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// No leakage.
// ---------------------------------------------------------------------------

describe("no secret leakage (§13.1)", () => {
  it("never logs the JWT, the installation token or upstream bodies", async () => {
    const clock = fakeClock();
    const app = createAppFetch(
      { revoke: () => jsonResponse({ message: "SECRET upstream detail" }, 500) },
      clock,
    );
    const jwt = jwtProvider({ now: clock.now });
    const provider = createInstallationTokenProvider({
      installationIdProvider: createInstallationIdProvider({
        org: ORG,
        jwtProvider: jwt,
        fetchImpl: app.fetchImpl,
        now: clock.now,
      }),
      jwtProvider: jwt,
      fetchImpl: app.fetchImpl,
      now: clock.now,
      onRevokeFailure: () => undefined,
    });
    const captured = await captureConsole(async () => {
      await provider.get(SECRETS_READ);
      await provider.dispose();
    });
    expect(captured).not.toContain(TOKEN_CANARY);
    expect(captured).not.toContain("SECRET upstream detail");
    expect(captured).not.toMatch(/eyJ[A-Za-z0-9_-]+\./); // any JWT-shaped string
  });

  it("keeps the private key out of errors", async () => {
    const error = await jwtProvider({ privateKeyPkcs8: new TextEncoder().encode("not-a-key") })
      .get()
      .catch((caught: unknown) => caught);
    expect(String(error)).not.toContain("not-a-key");
    expect(String(error)).not.toContain(PKCS8_PEM.split("\n")[1] ?? "impossible");
  });
});

describe("bounded reads and timeout signals", () => {
  it("rejects oversized installation and token responses (>1 MiB)", async () => {
    const oversized = () =>
      new Response("x".repeat(UPSTREAM_MAX_RESPONSE_BYTES + 1), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    const appInstall = createAppFetch({ installation: oversized });
    const idProvider = createInstallationIdProvider({
      org: ORG,
      jwtProvider: jwtProvider(),
      fetchImpl: appInstall.fetchImpl,
    });
    await expect(idProvider.get()).rejects.toMatchObject({ reason: "upstream_error", upstreamStatus: null });

    const oversizedToken = () =>
      new Response("x".repeat(UPSTREAM_MAX_RESPONSE_BYTES + 1), {
        status: 201,
        headers: { "Content-Type": "application/json" },
      });
    const appToken = createAppFetch({ mint: oversizedToken });
    await expect(
      mintInstallationToken({
        installationId: 99,
        permissions: SECRETS_READ,
        jwtProvider: jwtProvider(),
        fetchImpl: appToken.fetchImpl,
      }),
    ).rejects.toMatchObject({ reason: "upstream_error", upstreamStatus: null });
  });

  it("passes an AbortSignal on installation, mint, and revoke requests", async () => {
    const clock = fakeClock();
    const signals: Array<AbortSignal | undefined> = [];
    const base = createAppFetch({}, clock);
    const fetchWithSignal: typeof fetch = async (input, init) => {
      signals.push(init?.signal ?? undefined);
      return base.fetchImpl(input, init);
    };
    const jwt = jwtProvider({ now: clock.now });
    const idProvider = createInstallationIdProvider({
      org: ORG,
      jwtProvider: jwt,
      fetchImpl: fetchWithSignal,
      now: clock.now,
    });
    const installationId = await idProvider.get();
    await mintInstallationToken({
      installationId,
      permissions: SECRETS_READ,
      jwtProvider: jwt,
      fetchImpl: fetchWithSignal,
      now: clock.now,
    });
    await revokeInstallationToken(TOKEN_CANARY, fetchWithSignal);
    expect(signals).toHaveLength(3);
    for (const signal of signals) expect(signal).toBeInstanceOf(AbortSignal);
  });
});
