import { describe, expect, it } from "vitest";
import { handleRequest } from "../src/index";
import type { Env } from "../src/config";
import {
  TEST_INSTALLATION_TOKEN,
  TEST_ORG,
  TEST_ORIGIN,
  TEST_TOKEN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  request,
  validEnv,
  type GithubFetch,
} from "./helpers";

const ORG_PATH = `/orgs/${TEST_ORG}`;
const VARIABLES_PATH = `${ORG_PATH}/actions/variables`;
const SECRETS_PATH = `${ORG_PATH}/actions/secrets`;
const PUBLIC_KEY_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

function readEnv(overrides: Partial<Env> = {}): Env {
  return validEnv({
    ALLOWED_SECRET_NAMES: '["NVIDIA_API_KEY_1","OTHER_KEY"]',
    RATE_LIMITER: createFakeRateLimiter().namespace,
    ...overrides,
  });
}

async function callRead(path: string, github: GithubFetch, env: Env = readEnv(), init: RequestInit = {}): Promise<Response> {
  return handleRequest(bearerRequest(path, TEST_TOKEN, init), env, { fetchImpl: github.fetchImpl });
}

function callsTo(github: GithubFetch, predicate: (url: URL, init?: RequestInit) => boolean) {
  return github.calls.filter((call) => predicate(new URL(call.url), call.init));
}

function actionCalls(github: GithubFetch) {
  return callsTo(github, (url) => url.pathname.startsWith(`${ORG_PATH}/actions/`));
}

function mintCalls(github: GithubFetch) {
  return callsTo(github, (url) => url.pathname.endsWith("/access_tokens"));
}

function revokeCalls(github: GithubFetch) {
  return callsTo(github, (url, init) => url.pathname === "/installation/token" && init?.method === "DELETE");
}

function mintedPermissions(github: GithubFetch): unknown {
  const mint = mintCalls(github)[0];
  const body = JSON.parse(String(mint?.init?.body ?? "{}")) as { permissions?: unknown };
  return body.permissions;
}

function authorizationOf(call: { init?: RequestInit }): string | null {
  const headers = call.init?.headers;
  return headers instanceof Headers ? headers.get("authorization") : ((headers as Record<string, string> | undefined)?.["Authorization"] ?? null);
}

function entry(name: string, created = "2026-12-01T00:00:00Z", updated = "2026-12-02T00:00:00Z") {
  return { name, created_at: created, updated_at: updated };
}

// ---------------------------------------------------------------------------
// GET /v1/actions/variables
// ---------------------------------------------------------------------------

describe("GET /v1/actions/variables (§6.4, §10.2)", () => {
  it("lists allowlisted variables without values and with a variables:read token", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === VARIABLES_PATH
          ? jsonResponse({
              total_count: 3,
              variables: [
                { ...entry("NVIDIA_API_KEY_1"), value: "SECRET_VARIABLE_VALUE" },
                { ...entry("not_allowed"), value: "x" },
                { ...entry("nvidia_api_key_1", "later", "later"), value: "dup" },
              ],
            })
          : jsonResponse({ message: "not found" }, 404),
    });

    const response = await callRead("/v1/actions/variables", github);
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(JSON.parse(text)).toEqual({
      variables: [entry("NVIDIA_API_KEY_1")],
      count: 1,
    });
    expect(text).not.toContain("SECRET_VARIABLE_VALUE");
    expect(text).not.toContain("total_count");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("X-Request-Id")).not.toBeNull();

    const listCall = actionCalls(github)[0];
    expect(new URL(String(listCall?.url)).search).toBe("?per_page=100&page=1");
    expect(authorizationOf(listCall ?? {})).toBe(`Bearer ${TEST_INSTALLATION_TOKEN}`);
    expect(mintedPermissions(github)).toEqual({
      metadata: "read",
      organization_actions_variables: "read",
    });
    expect(revokeCalls(github)).toHaveLength(1);
  });

  it("paginates up to total_count and deduplicates after canonicalization", async () => {
    const github = createGithubFetch({
      upstream: (url) => {
        if (url.pathname !== VARIABLES_PATH) return jsonResponse({}, 404);
        const page = url.searchParams.get("page");
        if (page === "1") {
          return jsonResponse({
            total_count: 101,
            variables: Array.from({ length: 100 }, () => entry("nvidia_api_key_1")),
          });
        }
        if (page === "2") return jsonResponse({ total_count: 101, variables: [entry("OTHER_KEY", "c2", "u2")] });
        return jsonResponse({}, 500);
      },
    });

    const response = await callRead("/v1/actions/variables", github);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      variables: [entry("NVIDIA_API_KEY_1"), entry("OTHER_KEY", "c2", "u2")],
      count: 2,
    });
    expect(actionCalls(github).map((call) => new URL(call.url).searchParams.get("page"))).toEqual(["1", "2"]);
  });

  it("fails with 502 when total_count changes between pages", async () => {
    const github = createGithubFetch({
      upstream: (url) => {
        if (url.pathname !== VARIABLES_PATH) return jsonResponse({}, 404);
        const page = url.searchParams.get("page");
        return page === "1"
          ? jsonResponse({ total_count: 101, variables: Array.from({ length: 100 }, () => entry("X")) })
          : jsonResponse({ total_count: 99, variables: [entry("Y")] });
      },
    });
    const response = await callRead("/v1/actions/variables", github);
    expect(response.status).toBe(502);
  });

  it("accepts exactly 1000 items (cap boundary)", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ total_count: 1000, variables: Array.from({ length: 100 }, () => entry("X")) }),
    });
    const response = await callRead("/v1/actions/variables", github);
    expect(response.status).toBe(200);
  });

  it("fails with 502 instead of returning a truncated list over 1000 items", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ total_count: 1001, variables: [] }),
    });
    const response = await callRead("/v1/actions/variables", github);
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });

  it("returns an empty list for an empty allowlist", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ total_count: 1, variables: [{ ...entry("NVIDIA_API_KEY_1"), value: "x" }] }),
    });
    const response = await callRead("/v1/actions/variables", github, readEnv({ ALLOWED_SECRET_NAMES: "[]" }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ variables: [], count: 0 });
  });
});

// ---------------------------------------------------------------------------
// GET /v1/actions/variables/{name}
// ---------------------------------------------------------------------------

describe("GET /v1/actions/variables/{name} (§6.2, §10.2)", () => {
  it("returns the canonical name with the value and no-store", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? jsonResponse({ name: "NVIDIA_API_KEY_1", value: "VARIABLE_VALUE", created_at: "c", updated_at: "u" })
          : jsonResponse({}, 404),
    });

    const response = await callRead("/v1/actions/variables/nvidia_api_key_1", github);
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.json()).toEqual({
      name: "NVIDIA_API_KEY_1",
      value: "VARIABLE_VALUE",
      created_at: "c",
      updated_at: "u",
    });
  });

  it("decodes a single-encoded segment exactly once", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? jsonResponse({ name: "NVIDIA_API_KEY_1", value: "v", created_at: "c", updated_at: "u" })
          : jsonResponse({}, 404),
    });
    const response = await callRead("/v1/actions/variables/%6eVIDIA_API_KEY_1", github);
    expect(response.status).toBe(200);
  });

  it("maps upstream 404 to the client 404 not_found", async () => {
    const github = createGithubFetch({ upstream: () => jsonResponse({ message: "nope" }, 404) });
    const response = await callRead("/v1/actions/variables/NVIDIA_API_KEY_1", github);
    expect(response.status).toBe(404);
    expect(await response.json()).toMatchObject({ error: "not_found" });
  });

  it("rejects a non-allowlisted name with 403 before minting a token", async () => {
    const github = createGithubFetch();
    const response = await callRead("/v1/actions/variables/NOT_ALLOWED", github);
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ error: "name_not_allowed" });
    expect(mintCalls(github)).toHaveLength(0);
    expect(actionCalls(github)).toHaveLength(0);
  });

  it.each(["/v1/actions/variables/1A", "/v1/actions/variables/%252F"])(
    "rejects an invalid name %s with 400 before minting",
    async (path) => {
      const github = createGithubFetch();
      const response = await callRead(path, github);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: "invalid_request" });
      expect(mintCalls(github)).toHaveLength(0);
      expect(actionCalls(github)).toHaveLength(0);
    },
  );

  it("answers 404 for a secret GET by name and 403 read_only for writes by default", async () => {
    const cases = [
      ["GET", "/v1/actions/secrets/NVIDIA_API_KEY_1", 404],
      ["PUT", "/v1/actions/secrets/NVIDIA_API_KEY_1", 403],
      ["DELETE", "/v1/actions/secrets/NVIDIA_API_KEY_1", 403],
    ] as const;
    for (const [method, path, status] of cases) {
      const github = createGithubFetch();
      const response = await callRead(path, github, readEnv(), { method });
      expect(response.status, `${method} ${path}`).toBe(status);
      expect(mintCalls(github)).toHaveLength(0);
    }
  });
});

// ---------------------------------------------------------------------------
// GET /v1/actions/secrets
// ---------------------------------------------------------------------------

describe("GET /v1/actions/secrets (§6.4, §10.2)", () => {
  it("lists allowlisted secret names only, with a secrets:read token", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === SECRETS_PATH
          ? jsonResponse({
              total_count: 2,
              secrets: [entry("OTHER_KEY"), entry("not_allowed")],
            })
          : jsonResponse({}, 404),
    });

    const response = await callRead("/v1/actions/secrets", github);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ secrets: [entry("OTHER_KEY")], count: 1 });
    expect(mintedPermissions(github)).toEqual({ metadata: "read", organization_secrets: "read" });
    expect(revokeCalls(github)).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// GET /v1/actions/secrets/public-key
// ---------------------------------------------------------------------------

describe("GET /v1/actions/secrets/public-key (§9.2, §11.4)", () => {
  it("returns the validated key with key_id kept as a string", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${SECRETS_PATH}/public-key`
          ? jsonResponse({ key_id: "568250167242205012", key: PUBLIC_KEY_B64 })
          : jsonResponse({}, 404),
    });

    const response = await callRead("/v1/actions/secrets/public-key", github);
    expect(response.status).toBe(200);
    const body = (await response.json()) as { key_id: string; key: string };
    expect(body).toEqual({ key_id: "568250167242205012", key: PUBLIC_KEY_B64 });
    expect(typeof body.key_id).toBe("string");
    expect(mintedPermissions(github)).toEqual({ metadata: "read", organization_secrets: "read" });
  });

  it.each(["abc", "12ab", "", "1".repeat(65)])("answers 502 for an upstream key_id %s", async (keyId) => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ key_id: keyId, key: PUBLIC_KEY_B64 }),
    });
    const response = await callRead("/v1/actions/secrets/public-key", github);
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });

  it("answers 502 for an invalid public key (URL-safe, wrong length, non-canonical)", async () => {
    // 0xfb bytes encode to base64 containing "+" and "/", so the URL-safe
    // variant is genuinely different and must be rejected.
    const plusSlashKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(0xfb)));
    const urlSafe = plusSlashKey.replace(/\+/gu, "-").replace(/\//gu, "_");
    const shortKey = btoa(String.fromCharCode(...new Uint8Array(16).fill(7)));
    for (const key of [urlSafe, shortKey, "AB==", PUBLIC_KEY_B64.replace(/=$/u, "")]) {
      const github = createGithubFetch({ upstream: () => jsonResponse({ key_id: "1", key }) });
      const response = await callRead("/v1/actions/secrets/public-key", github);
      expect(response.status, key).toBe(502);
    }
  });

  it("maps an upstream 404 on the public key to 502, not 404", async () => {
    const github = createGithubFetch({ upstream: () => jsonResponse({ message: "nope" }, 404) });
    const response = await callRead("/v1/actions/secrets/public-key", github);
    expect(response.status).toBe(502);
  });
});

// ---------------------------------------------------------------------------
// Upstream error mapping for reads (§11.4 -> §10.3)
// ---------------------------------------------------------------------------

describe("upstream error mapping for reads (§11.4, §10.3)", () => {
  async function statusFor(upstream: () => Response): Promise<Response> {
    const github = createGithubFetch({ upstream });
    return callRead("/v1/actions/variables/NVIDIA_API_KEY_1", github);
  }

  it("maps 3xx (never followed) to 502", async () => {
    const response = await statusFor(
      () => new Response(null, { status: 302, headers: { Location: "https://evil.example/steal" } }),
    );
    expect(response.status).toBe(502);
    expect(((await response.json()) as { error: string }).error).toBe("upstream_error");
  });

  it.each([401, 403, 500, 503])("maps upstream %i to 502", async (status) => {
    const response = await statusFor(() => jsonResponse({ message: "SECRET upstream detail" }, status));
    expect(response.status).toBe(502);
    const text = await response.text();
    expect(text).not.toContain("SECRET upstream detail");
  });

  it("maps upstream 422 to 400 invalid_request", async () => {
    const response = await statusFor(() => jsonResponse({ message: "validation" }, 422));
    expect(response.status).toBe(400);
    expect(((await response.json()) as { error: string }).error).toBe("invalid_request");
  });

  it("maps upstream 429 to 503 upstream_rate_limited with a capped Retry-After", async () => {
    const response = await statusFor(() => jsonResponse({}, 429, { "Retry-After": "120" }));
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("60");
    expect(((await response.json()) as { error: string }).error).toBe("upstream_rate_limited");
  });

  it("maps a 403 secondary limit to 503 upstream_rate_limited", async () => {
    const response = await statusFor(() => jsonResponse({}, 403, { "X-RateLimit-Remaining": "0" }));
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("60");
  });

  it("maps an invalid upstream JSON body to 502", async () => {
    const response = await statusFor(() => new Response("{not json", { status: 200 }));
    expect(response.status).toBe(502);
  });

  it("maps a mismatching upstream variable name to 502", async () => {
    const response = await statusFor(() =>
      jsonResponse({ name: "OTHER_KEY", value: "v", created_at: "c", updated_at: "u" }),
    );
    expect(response.status).toBe(502);
  });
});

// ---------------------------------------------------------------------------
// Token lifecycle and leakage
// ---------------------------------------------------------------------------

describe("installation token lifecycle (§7.3, §7.4, §13.1)", () => {
  it("revokes the token even when the upstream call fails", async () => {
    const github = createGithubFetch({ upstream: () => jsonResponse({}, 500) });
    const response = await callRead("/v1/actions/variables/NVIDIA_API_KEY_1", github);
    expect(response.status).toBe(502);
    expect(revokeCalls(github)).toHaveLength(1);
  });

  it("never sends expires_at when minting and never exposes tokens", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${SECRETS_PATH}/public-key`
          ? jsonResponse({ key_id: "1", key: PUBLIC_KEY_B64 })
          : jsonResponse({}, 404),
    });
    const response = await callRead("/v1/actions/secrets/public-key", github);
    expect(response.status).toBe(200);
    const mintBody = JSON.parse(String(mintCalls(github)[0]?.init?.body)) as Record<string, unknown>;
    expect(Object.keys(mintBody)).toEqual(["permissions"]);
    const text = await response.text();
    expect(text).not.toContain(TEST_INSTALLATION_TOKEN);
    expect(text).not.toContain(TEST_TOKEN);
  });

  it("uses the user token only for auth calls and the installation token for Actions", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === SECRETS_PATH ? jsonResponse({ total_count: 0, secrets: [] }) : jsonResponse({}, 404),
    });
    await callRead("/v1/actions/secrets", github);
    for (const call of github.calls) {
      const path = new URL(call.url).pathname;
      if (path.startsWith(`${ORG_PATH}/actions/`) || path === "/installation/token") {
        expect(authorizationOf(call)).toBe(`Bearer ${TEST_INSTALLATION_TOKEN}`);
      } else if (path === "/user" || path.includes("/members")) {
        expect(authorizationOf(call)).toBe(`Bearer ${TEST_TOKEN}`);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// URL limit, rate limit bucket, CORS
// ---------------------------------------------------------------------------

describe("request limits and buckets for reads (§11.3, §12)", () => {
  it("rejects a URL longer than 2 KiB with 400", async () => {
    const github = createGithubFetch();
    const response = await callRead(`/v1/actions/variables?x=${"a".repeat(2100)}`, github);
    expect(response.status).toBe(400);
    expect(actionCalls(github)).toHaveLength(0);
  });

  it("spends the read bucket for authenticated GET routes", async () => {
    const limiter = createFakeRateLimiter({ limits: { read: 1 } });
    const env = readEnv({ RATE_LIMITER: limiter.namespace });
    const github = createGithubFetch({
      upstream: (url) => (url.pathname === SECRETS_PATH ? jsonResponse({ total_count: 0, secrets: [] }) : jsonResponse({}, 404)),
    });
    expect((await callRead("/v1/actions/secrets", github, env)).status).toBe(200);
    expect((await callRead("/v1/actions/secrets", github, env)).status).toBe(429);
  });

  it("keeps exact-origin CORS on read responses and answers preflight for the new routes", async () => {
    const github = createGithubFetch({
      upstream: (url) => (url.pathname === SECRETS_PATH ? jsonResponse({ total_count: 0, secrets: [] }) : jsonResponse({}, 404)),
    });
    const response = await callRead("/v1/actions/secrets", github, readEnv(), { headers: { Origin: TEST_ORIGIN } });
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe(TEST_ORIGIN);

    const preflight = await handleRequest(
      request("/v1/actions/secrets", {
        method: "OPTIONS",
        headers: { Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET" },
      }),
      readEnv(),
    );
    expect(preflight.status).toBe(204);
  });
});
