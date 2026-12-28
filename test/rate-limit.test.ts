import { describe, expect, it } from "vitest";
import {
  DEFAULT_RATE_LIMITS,
  RateLimiter,
  RateLimiterCore,
  hmacClientKey,
  parseRateLimits,
  rateLimitKey,
  type RateLimitStorage,
} from "../src/rate-limit";
import { handleRequest } from "../src/index";
import {
  TEST_OWNER_ID,
  TEST_OWNER_LOGIN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  request,
  validEnv,
} from "./helpers";

function memoryStorage(): { storage: RateLimitStorage; map: Map<string, unknown> } {
  const map = new Map<string, unknown>();
  return {
    map,
    storage: {
      async get<T>(key: string): Promise<T | undefined> {
        return map.get(key) as T | undefined;
      },
      async put<T>(key: string, value: T): Promise<void> {
        map.set(key, value);
      },
      async delete(key: string): Promise<boolean> {
        return map.delete(key);
      },
    },
  };
}

const SALT = "0123456789abcdef0123456789abcdef";

describe("HMAC client key (§12)", () => {
  it("is deterministic hex HMAC-SHA-256 and never contains the raw IP", async () => {
    const first = await hmacClientKey(SALT, "203.0.113.7");
    const second = await hmacClientKey(SALT, "203.0.113.7");
    const other = await hmacClientKey(SALT, "203.0.113.8");
    expect(first).toBe(second);
    expect(first).not.toBe(other);
    expect(first).toMatch(/^[0-9a-f]{64}$/);
    expect(first).not.toContain("203.0.113.7");
  });

  it("uses CF-Connecting-IP and ignores X-Forwarded-For", async () => {
    const withCf = new Request("https://proxy.example/v1/whoami", {
      headers: { "CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "198.51.100.1" },
    });
    const withOtherXff = new Request("https://proxy.example/v1/whoami", {
      headers: { "CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "198.51.100.99" },
    });
    expect(await rateLimitKey(SALT, withCf)).toBe(await rateLimitKey(SALT, withOtherXff));
    expect(await rateLimitKey(SALT, withCf)).toBe(`ip:${await hmacClientKey(SALT, "203.0.113.7")}`);
  });

  it("falls back to the 'unknown' bucket without CF-Connecting-IP", async () => {
    expect(await rateLimitKey(SALT, request())).toBe("unknown");
  });
});

describe("RateLimiterCore (§12)", () => {
  it("counts common once per request and resets on the next fixed window", async () => {
    let now = 0;
    const { storage, map } = memoryStorage();
    const core = new RateLimiterCore(storage, { ...DEFAULT_RATE_LIMITS, common: 2 }, () => now);
    expect((await core.preAuth()).allowed).toBe(true);
    expect((await core.preAuth()).allowed).toBe(true);
    const denied = await core.preAuth();
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfter).toBe(60);
    now = 60_000;
    expect((await core.preAuth()).allowed).toBe(true);
    const state = map.get("window") as { common: number; windowStart: number };
    expect(state.common).toBe(1);
    expect(state.windowStart).toBe(60_000);
  });

  it("checks the auth bucket against already-recorded spends without spending it", async () => {
    const { storage } = memoryStorage();
    const core = new RateLimiterCore(storage, { ...DEFAULT_RATE_LIMITS, auth: 1 }, () => 0);
    expect((await core.preAuth()).allowed).toBe(true);
    expect((await core.settle("auth")).allowed).toBe(true);
    expect((await core.preAuth()).allowed).toBe(false);
  });

  it("enforces read and write limits independently", async () => {
    const { storage } = memoryStorage();
    const core = new RateLimiterCore(storage, { auth: 30, read: 1, write: 1, common: 100 }, () => 0);
    expect((await core.settle("read")).allowed).toBe(true);
    expect((await core.settle("read")).allowed).toBe(false);
    expect((await core.settle("write")).allowed).toBe(true);
    expect((await core.settle("write")).allowed).toBe(false);
  });

  it("computes Retry-After inside the window", async () => {
    let now = 15_000;
    const { storage } = memoryStorage();
    const core = new RateLimiterCore(storage, DEFAULT_RATE_LIMITS, () => now);
    expect((await core.preAuth()).retryAfter).toBe(45);
    now = 59_500;
    expect((await core.preAuth()).retryAfter).toBe(1);
  });

  it("drops a finished window on alarm", async () => {
    let now = 0;
    const { storage, map } = memoryStorage();
    const core = new RateLimiterCore(storage, DEFAULT_RATE_LIMITS, () => now);
    await core.preAuth();
    expect(map.has("window")).toBe(true);
    await core.expireFinishedWindow();
    expect(map.has("window")).toBe(true); // still current
    now = 120_000;
    await core.expireFinishedWindow();
    expect(map.has("window")).toBe(false);
  });
});

describe("RateLimiter Durable Object", () => {
  it("handles pre-auth and settle messages and rejects garbage", async () => {
    const { storage } = memoryStorage();
    const object = new RateLimiter({ storage }, {});
    const pre = await object.fetch(
      new Request("https://rate-limiter.internal/", { method: "POST", body: JSON.stringify({ op: "pre-auth" }) }),
    );
    expect(await pre.json()).toMatchObject({ allowed: true });

    const settle = await object.fetch(
      new Request("https://rate-limiter.internal/", { method: "POST", body: JSON.stringify({ op: "settle", bucket: "read" }) }),
    );
    expect(await settle.json()).toMatchObject({ allowed: true });

    for (const body of ["not json", JSON.stringify({ op: "nope" }), JSON.stringify({ op: "settle", bucket: "other" })]) {
      const response = await object.fetch(new Request("https://rate-limiter.internal/", { method: "POST", body }));
      expect(response.status).toBe(400);
    }
  });

  it("stores only window counters, never the client key or an IP", async () => {
    const { storage, map } = memoryStorage();
    const object = new RateLimiter({ storage }, {});
    await object.fetch(
      new Request("https://rate-limiter.internal/", { method: "POST", body: JSON.stringify({ op: "pre-auth" }) }),
    );
    const dump = JSON.stringify([...map.entries()]);
    expect(dump).not.toContain("203.0.113.7");
    expect(dump).toContain("window");
  });
});

describe("rate limit through the Worker (§11.1, §12)", () => {
  it("returns 429 with Retry-After once the common ceiling is hit", async () => {
    const world = createFakeRateLimiter({ limits: { common: 2 } });
    const env = validEnv({ RATE_LIMITER: world.namespace });
    const github = createGithubFetch();
    for (let i = 0; i < 2; i++) {
      const response = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
      expect(response.status).toBe(200);
    }
    const denied = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
    expect(denied.status).toBe(429);
    const retryAfter = Number(denied.headers.get("Retry-After"));
    expect(Number.isInteger(retryAfter)).toBe(true);
    expect(retryAfter).toBeGreaterThanOrEqual(1);
    expect(retryAfter).toBeLessThanOrEqual(60);
    const body = await denied.json();
    expect(body).toMatchObject({ error: "rate_limited" });
  });

  it("counts failed auth attempts in the auth bucket and blocks afterwards", async () => {
    const world = createFakeRateLimiter({ limits: { auth: 1 } });
    const env = validEnv({ RATE_LIMITER: world.namespace });
    const github = createGithubFetch();
    const first = await handleRequest(request(), env, { fetchImpl: github.fetchImpl });
    expect(first.status).toBe(401);
    const second = await handleRequest(request(), env, { fetchImpl: github.fetchImpl });
    expect(second.status).toBe(429);
    expect(world.ops.filter((op) => op.bucket === "auth")).toHaveLength(1);
  });

  it("settles authenticated GET into read and PUT/DELETE into write", async () => {
    const world = createFakeRateLimiter({ limits: { write: 1 } });
    const env = validEnv({ RATE_LIMITER: world.namespace });
    const github = createGithubFetch();
    await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
    expect(world.ops.filter((op) => op.bucket === "read")).toHaveLength(1);
    expect(world.ops.filter((op) => op.bucket === "auth")).toHaveLength(0);

    const put1 = await handleRequest(bearerRequest("/v1/actions/secrets/X", "T".repeat(20), { method: "PUT" }), env, { fetchImpl: github.fetchImpl });
    expect(put1.status).toBe(403); // read-only by default, but the write bucket was spent
    const put2 = await handleRequest(bearerRequest("/v1/actions/secrets/X", "T".repeat(20), { method: "PUT" }), env, { fetchImpl: github.fetchImpl });
    expect(put2.status).toBe(429); // write bucket exhausted
    expect(world.ops.filter((op) => op.bucket === "write")).toHaveLength(2);
  });

  it("fails closed to 500 when the DO answers a malformed decision", async () => {
    const github = createGithubFetch();
    const badDecisions: unknown[] = [
      { allowed: false, retryAfter: -5 },
      { allowed: false, retryAfter: 0 },
      { allowed: false, retryAfter: 1.5 },
      { allowed: false, retryAfter: "5" },
      { allowed: false },
      null,
    ];
    for (const decision of badDecisions) {
      const env = validEnv({
        RATE_LIMITER: {
          idFromName: () => "malformed",
          get: () => ({
            fetch: async () => new Response(JSON.stringify(decision), { status: 200 }),
          }),
        },
      });
      const response = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
      expect(response.status).toBe(500);
      expect(response.headers.get("Retry-After")).toBeNull();
      expect(await response.json()).toMatchObject({ error: "internal_error" });
      expect((response.headers.get("Content-Type") ?? "")).toContain("application/json");
    }
  });

  it("does not consume the limit for /health (DO is never contacted)", async () => {
    const env = validEnv({
      RATE_LIMITER: {
        idFromName() {
          throw new Error("DO must not be called for /health");
        },
        get() {
          throw new Error("DO must not be called for /health");
        },
      },
    });
    for (const path of ["/health", "/health?x=1"]) {
      const response = await handleRequest(request(path), env, { fetchImpl: createGithubFetch().fetchImpl });
      expect(response.status).toBe(200);
    }
  });

  it("uses the HMAC of CF-Connecting-IP as the DO name", async () => {
    const world = createFakeRateLimiter();
    const env = validEnv({ RATE_LIMITER: world.namespace });
    const github = createGithubFetch();
    await handleRequest(
      bearerRequest("/v1/whoami", "T".repeat(20), { headers: { "CF-Connecting-IP": "203.0.113.7", "X-Forwarded-For": "198.51.100.1" } }),
      env,
      { fetchImpl: github.fetchImpl },
    );
    const expected = `ip:${await hmacClientKey(env.DEPLOYMENT_SALT as string, "203.0.113.7")}`;
    expect(world.names).toEqual([expected, expected]);
    expect(world.names[0]).not.toContain("203.0.113.7");
  });
});

describe("parseRateLimits", () => {
  it("applies safe defaults and rejects junk", () => {
    expect(parseRateLimits({})).toEqual(DEFAULT_RATE_LIMITS);
    expect(parseRateLimits({ RATE_LIMIT_AUTH_PER_MIN: "5" })).toEqual({ ...DEFAULT_RATE_LIMITS, auth: 5 });
    expect(parseRateLimits({ RATE_LIMIT_AUTH_PER_MIN: "0" })).toBeNull();
    expect(parseRateLimits({ RATE_LIMIT_AUTH_PER_MIN: "abc" })).toBeNull();
  });
});

describe("auth identity used by whoami", () => {
  it("returns the owner identity", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const github = createGithubFetch();
    const response = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
    expect(await response.json()).toEqual({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, org_admin: true });
  });
});
