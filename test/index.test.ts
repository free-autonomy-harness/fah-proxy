import { describe, expect, it } from "vitest";
import { handleRequest } from "../src/index";
import {
  TEST_ORIGIN,
  TEST_OWNER_ID,
  TEST_OWNER_LOGIN,
  TEST_TOKEN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  prefixedToken,
  request,
  validEnv,
} from "./helpers";

function expectStandardHeaders(response: Response): void {
  expect(response.headers.get("Cache-Control")).toBe("no-store");
  expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
  expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
  expect(response.headers.get("X-Request-Id")).toMatch(/^[0-9a-f-]{36}$/);
  expect(response.headers.get("Vary")).toBe("Origin");
  expect(response.headers.get("Access-Control-Allow-Credentials")).toBeNull();
}

describe("GET /health (§10.1)", () => {
  it("answers 200 without any config", async () => {
    const response = await handleRequest(request("/health"), {});
    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
    expect(await response.json()).toEqual({ status: "ok" });
    expectStandardHeaders(response);
  });

  it("never applies CORS, even for a foreign Origin", async () => {
    for (const origin of ["https://evil.example", TEST_ORIGIN]) {
      const response = await handleRequest(request("/health", { headers: { Origin: origin } }), {});
      expect(response.status).toBe(200);
      expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(response.headers.get("Access-Control-Allow-Methods")).toBeNull();
      expect(response.headers.get("Vary")).toBe("Origin");
    }
  });

  it("is 404 for non-GET methods (OPTIONS /health is not a preflight)", async () => {
    for (const method of ["OPTIONS", "POST", "PUT"]) {
      const response = await handleRequest(request("/health", { method, headers: { Origin: TEST_ORIGIN } }), {});
      expect(response.status).toBe(404);
      expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
    }
  });
});

describe("fail-closed config (§4.2)", () => {
  it("answers 503 config_invalid without OWNER_USER_ID", async () => {
    const env = validEnv({ OWNER_USER_ID: undefined });
    const response = await handleRequest(bearerRequest(), env);
    expect(response.status).toBe(503);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ error: "config_invalid" });
    expect(JSON.stringify(body)).not.toContain("OWNER_USER_ID");
  });

  it("answers 503 for a missing salt before touching the DO", async () => {
    const env = validEnv({
      DEPLOYMENT_SALT: undefined,
      RATE_LIMITER: {
        idFromName() {
          throw new Error("DO must not be called without a valid config");
        },
        get() {
          throw new Error("DO must not be called without a valid config");
        },
      },
    });
    const response = await handleRequest(bearerRequest(), env);
    expect(response.status).toBe(503);
    expect(((await response.json()) as { error: string }).error).toBe("config_invalid");
  });

  it("answers 503 for an invalid ALLOWED_ORIGIN for browser and curl alike", async () => {
    const env = validEnv({ ALLOWED_ORIGIN: "http://console.example.com" });
    for (const req of [bearerRequest(), request("/v1/whoami", { headers: { Origin: "http://console.example.com" } })]) {
      const response = await handleRequest(req, env);
      expect(response.status).toBe(503);
      expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
    }
  });

  it("still serves /health with an invalid config", async () => {
    const response = await handleRequest(request("/health"), { OWNER_USER_ID: "0" });
    expect(response.status).toBe(200);
  });

  it("keeps ACAO for the exact allowed origin on 503 config_invalid and drops it for others", async () => {
    // A valid ALLOWED_ORIGIN with another field invalid still grants the exact
    // allowed origin its ACAO on the fail-closed 503 (§11.2).
    const env = validEnv({ OWNER_USER_ID: undefined });
    const allowed = await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), env);
    expect(allowed.status).toBe(503);
    expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);

    const foreign = await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), env);
    expect(foreign.status).toBe(503);
    expect(foreign.headers.get("Access-Control-Allow-Origin")).toBeNull();

    const noOrigin = await handleRequest(request("/v1/whoami"), env);
    expect(noOrigin.status).toBe(503);
    expect(noOrigin.headers.get("Access-Control-Allow-Origin")).toBeNull();

    // An invalid ALLOWED_ORIGIN never produces ACAO, even for its own string.
    const invalidOrigin = validEnv({ ALLOWED_ORIGIN: "http://console.example.com" });
    const response = await handleRequest(
      request("/v1/whoami", { headers: { Origin: "http://console.example.com" } }),
      invalidOrigin,
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("keeps ACAO for the exact allowed origin when RATE_LIMITER is missing", async () => {
    const env = validEnv({ RATE_LIMITER: undefined });
    const allowed = await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), env);
    expect(allowed.status).toBe(503);
    expect(((await allowed.json()) as { error: string }).error).toBe("config_invalid");
    expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);

    const foreign = await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), env);
    expect(foreign.status).toBe(503);
    expect(foreign.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });
});

describe("CORS through the Worker (§11.2)", () => {
  it("denies a foreign Origin with 403 and no ACAO", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), env);
    expect(response.status).toBe(403);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expectStandardHeaders(response);
  });

  it("adds the exact ACAO for the allowed origin on success and errors", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const github = createGithubFetch();

    const unauthorized = await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), env, { fetchImpl: github.fetchImpl });
    expect(unauthorized.status).toBe(401);
    expect(unauthorized.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);

    const ok = await handleRequest(bearerRequest("/v1/whoami", TEST_TOKEN, { headers: { Origin: TEST_ORIGIN } }), env, { fetchImpl: github.fetchImpl });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);
    expect(ok.headers.get("Access-Control-Allow-Credentials")).toBeNull();
    expect(ok.headers.get("Vary")).toBe("Origin");
  });

  it("answers a valid preflight with 204 and the CORS headers", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(
      request("/v1/whoami", {
        method: "OPTIONS",
        headers: { Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization" },
      }),
      env,
    );
    expect(response.status).toBe(204);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);
    expect(response.headers.get("Access-Control-Allow-Methods")).toBe("GET");
    expect(response.headers.get("Access-Control-Max-Age")).toBe("600");
    expectStandardHeaders(response);
  });

  it("answers 403 for a preflight from a foreign origin and 404 for unknown paths", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const denied = await handleRequest(
      request("/v1/whoami", { method: "OPTIONS", headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" } }),
      env,
    );
    expect(denied.status).toBe(403);
    expect(denied.headers.get("Access-Control-Allow-Origin")).toBeNull();

    const unknown = await handleRequest(request("/nope", { method: "OPTIONS", headers: { Origin: TEST_ORIGIN } }), env);
    expect(unknown.status).toBe(404);
  });

  it("keeps ACAO on a phase-1 429 for the allowed origin and drops it for a foreign one", async () => {
    const github = createGithubFetch();

    const allowedWorld = createFakeRateLimiter({ limits: { common: 1 } });
    const allowedEnv = validEnv({ RATE_LIMITER: allowedWorld.namespace });
    await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), allowedEnv, { fetchImpl: github.fetchImpl });
    const allowed = await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), allowedEnv, { fetchImpl: github.fetchImpl });
    expect(allowed.status).toBe(429);
    expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);
    expect(allowed.headers.get("Retry-After")).not.toBeNull();

    const foreignWorld = createFakeRateLimiter({ limits: { common: 1 } });
    const foreignEnv = validEnv({ RATE_LIMITER: foreignWorld.namespace });
    await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), foreignEnv, { fetchImpl: github.fetchImpl });
    const foreign = await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), foreignEnv, { fetchImpl: github.fetchImpl });
    expect(foreign.status).toBe(429);
    expect(foreign.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("keeps ACAO on a phase-1 500 for the allowed origin and drops it for a foreign one", async () => {
    const env = validEnv({
      RATE_LIMITER: {
        idFromName: () => "broken",
        get: () => ({
          fetch: async () => {
            throw new Error("SECRET rate limiter detail");
          },
        }),
      },
    });

    const allowed = await handleRequest(request("/v1/whoami", { headers: { Origin: TEST_ORIGIN } }), env);
    expect(allowed.status).toBe(500);
    expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);
    expect(await allowed.text()).not.toContain("SECRET rate limiter detail");

    const foreign = await handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), env);
    expect(foreign.status).toBe(500);
    expect(foreign.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("keeps ACAO on the post-auth settlement 500", async () => {
    const env = validEnv({
      RATE_LIMITER: {
        idFromName: () => "half-broken",
        get: () => ({
          fetch: async (_input: string, init?: RequestInit) => {
            const body = JSON.parse(String(init?.body ?? "{}")) as { op: string };
            if (body.op === "settle") throw new Error("settle failed");
            return Response.json({ allowed: true, retryAfter: 60 });
          },
        }),
      },
    });
    const response = await handleRequest(
      bearerRequest("/v1/whoami", TEST_TOKEN, { headers: { Origin: TEST_ORIGIN } }),
      env,
      { fetchImpl: createGithubFetch().fetchImpl },
    );
    expect(response.status).toBe(500);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);
  });
});

describe("auth through the Worker (§5)", () => {
  it("answers 401 with WWW-Authenticate when the token is missing", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(request("/v1/whoami"), env, { fetchImpl: createGithubFetch().fetchImpl });
    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toBe("Bearer");
    const body = (await response.json()) as { error: string; request_id: string };
    expect(body.error).toBe("unauthorized");
    expect(body.request_id).toBe(response.headers.get("X-Request-Id"));
  });

  it("answers 401 for ghs_/ghr_ tokens", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    for (const token of [prefixedToken("installation", "abc"), prefixedToken("refresh", "abc")]) {
      const response = await handleRequest(bearerRequest("/v1/whoami", token), env, { fetchImpl: createGithubFetch().fetchImpl });
      expect(response.status).toBe(401);
    }
  });

  it("answers 400 for a token in the query", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(request(`/v1/whoami?access_token=x`), env, { fetchImpl: createGithubFetch().fetchImpl });
    expect(response.status).toBe(400);
  });

  it("answers 403 when the org role is not admin", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const github = createGithubFetch({ membership: () => jsonResponse({ state: "active", role: "member" }) });
    const response = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
    expect(response.status).toBe(403);
  });

  it("answers 200 {id, login, org_admin} for the owner", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(bearerRequest(), env, { fetchImpl: createGithubFetch().fetchImpl });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, org_admin: true });
    expectStandardHeaders(response);
  });
});

describe("routing after auth (§10.1)", () => {
  it("answers 404 for unknown routes and every non-spec route", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const github = createGithubFetch();
    for (const [method, path] of [
      ["GET", "/repositories"],
      ["GET", "/v1/actions/secrets/NVIDIA_API_KEY_1"],
      ["POST", "/v1/whoami"],
      ["GET", "/v1/whoami/"],
    ] as const) {
      const response = await handleRequest(bearerRequest(path, TEST_TOKEN, { method }), env, { fetchImpl: github.fetchImpl });
      expect(response.status, `${method} ${path}`).toBe(404);
      expect(((await response.json()) as { error: string }).error).toBe("not_found");
    }

    // Write routes exist but the proxy is read-only by default (§10.4).
    for (const [method, path] of [
      ["PUT", "/v1/actions/secrets/NVIDIA_API_KEY_1"],
      ["DELETE", "/v1/actions/secrets/NVIDIA_API_KEY_1"],
    ] as const) {
      const response = await handleRequest(bearerRequest(path, TEST_TOKEN, { method }), env, { fetchImpl: github.fetchImpl });
      expect(response.status, `${method} ${path}`).toBe(403);
      expect(((await response.json()) as { error: string }).error).toBe("read_only");
    }
  });
});

describe("no secret leakage (§13.1)", () => {
  it("never logs tokens, cookie values or authorization material", async () => {
    const captured: string[] = [];
    const leakCanary = prefixedToken("installation", "leakCanary");
    const originals = { log: console.log, warn: console.warn, error: console.error, info: console.info, debug: console.debug };
    for (const name of ["log", "warn", "error", "info", "debug"] as const) {
      console[name] = (...args: unknown[]) => {
        captured.push(args.map((arg) => (typeof arg === "string" ? arg : JSON.stringify(arg))).join(" "));
      };
    }
    try {
      const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
      const github = createGithubFetch();
      await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
      await handleRequest(request("/v1/whoami", { headers: { Cookie: `s=${TEST_TOKEN}` } }), env, { fetchImpl: github.fetchImpl });
      await handleRequest(bearerRequest("/v1/whoami", leakCanary), env, { fetchImpl: github.fetchImpl });
      await handleRequest(request(`/v1/whoami?token=${TEST_TOKEN}`), env, { fetchImpl: github.fetchImpl });
    } finally {
      for (const name of ["log", "warn", "error", "info", "debug"] as const) console[name] = originals[name];
    }
    const joined = captured.join("\n");
    expect(joined).not.toContain(TEST_TOKEN);
    expect(joined).not.toContain(leakCanary);
    expect(joined).not.toContain(env_deploymentSalt());
  });

  function env_deploymentSalt(): string {
    return validEnv().DEPLOYMENT_SALT as string;
  }
});

describe("error shape (§10.2, §11.4)", () => {
  it("returns only {error, request_id} and keeps request_id equal to X-Request-Id", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const response = await handleRequest(bearerRequest("/v1/whoami", prefixedToken("installation", "x")), env, { fetchImpl: createGithubFetch().fetchImpl });
    const body = (await response.json()) as Record<string, unknown>;
    expect(Object.keys(body).sort()).toEqual(["error", "request_id"]);
    expect(body.request_id).toBe(response.headers.get("X-Request-Id"));
  });

  it("never forwards an upstream error message", async () => {
    const env = validEnv({ RATE_LIMITER: createFakeRateLimiter().namespace });
    const github = createGithubFetch({ user: () => jsonResponse({ message: "SECRET upstream detail", documentation_url: "https://docs" }, 500) });
    const response = await handleRequest(bearerRequest(), env, { fetchImpl: github.fetchImpl });
    const text = await response.text();
    expect(text).not.toContain("SECRET upstream detail");
    expect(text).not.toContain("documentation_url");
  });
});
