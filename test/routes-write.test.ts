import { describe, expect, it } from "vitest";
import type { Env } from "../src/config";
import { handleRequest } from "../src/index";
import { MAX_REQUEST_BODY_EMPTY_CHUNKS } from "../src/routes/secrets-write";
import { PublicKeyCache } from "../src/sealed";
import {
  TEST_INSTALLATION_TOKEN,
  TEST_ORG,
  TEST_TOKEN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
  type GithubFetch,
  type GithubScript,
} from "./helpers";

const ORG_PATH = `/orgs/${TEST_ORG}`;
const SECRETS_PATH = `${ORG_PATH}/actions/secrets`;
const NAME = "NVIDIA_API_KEY_1";
const SECRET_PATH = `${SECRETS_PATH}/${NAME}`;
const REPOSITORIES_PATH = `${SECRET_PATH}/repositories`;
const PUBLIC_KEY_PATH = `${SECRETS_PATH}/public-key`;
const KEY_ID = "568250167242205012";
const ROTATED_KEY_ID = "999999999999999999";
const PUBLIC_KEY_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const CIPHERTEXT_B64 = btoa(String.fromCharCode(...new Uint8Array(48).fill(9)));
const URL_SAFE_CIPHERTEXT_B64 = btoa(String.fromCharCode(...new Uint8Array(48).fill(0xfb)))
  .replace(/\+/gu, "-")
  .replace(/\//gu, "_");

function writeEnv(overrides: Partial<Env> = {}): Env {
  return validEnv({
    PROXY_READ_ONLY: "false",
    RATE_LIMITER: createFakeRateLimiter().namespace,
    ...overrides,
  });
}

function sealedBody(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({ encrypted_value: CIPHERTEXT_B64, key_id: KEY_ID, ...overrides });
}

interface WorldScript extends GithubScript {
  repositories?: () => Response | Promise<Response>;
}

function world(script: WorldScript = {}): GithubFetch {
  return createGithubFetch({
    ...script,
    upstream: (url, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.pathname === PUBLIC_KEY_PATH && method === "GET") {
        return script.upstream?.(url, init) ?? jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 });
      }
      if (url.pathname === SECRET_PATH) {
        if (method === "GET") {
          return script.upstream?.(url, init) ?? jsonResponse({ name: NAME, visibility: "all", created_at: "c", updated_at: "u" });
        }
        if (method === "PUT" || method === "DELETE") {
          return script.upstream?.(url, init) ?? new Response(null, { status: 204 });
        }
      }
      if (url.pathname === REPOSITORIES_PATH && method === "GET") {
        return script.repositories?.() ?? jsonResponse({ total_count: 0, repositories: [] });
      }
      return script.upstream?.(url, init) ?? jsonResponse({ message: "not found" }, 404);
    },
  });
}

async function call(
  method: "GET" | "PUT" | "DELETE",
  path: string,
  github: GithubFetch,
  env: Env = writeEnv(),
  init: RequestInit = {},
): Promise<Response> {
  return handleRequest(bearerRequest(path, TEST_TOKEN, { method, ...init }), env, { fetchImpl: github.fetchImpl });
}

function put(
  github: GithubFetch,
  body: string = sealedBody(),
  env: Env = writeEnv(),
  headers: Record<string, string> = { "Content-Type": "application/json" },
): Promise<Response> {
  return call("PUT", `/v1/actions/secrets/${NAME}`, github, env, { body, headers });
}

function putStream(github: GithubFetch, body: ReadableStream<Uint8Array>): Promise<Response> {
  const init: RequestInit & { duplex: "half" } = {
    method: "PUT",
    body,
    duplex: "half",
    headers: { "Content-Type": "application/json" },
  };
  return call("PUT", `/v1/actions/secrets/${NAME}`, github, writeEnv(), init);
}

function streamOf(chunks: readonly Uint8Array[]): ReadableStream<Uint8Array> {
  const iterator = chunks[Symbol.iterator]();
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      const next = iterator.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
  });
}

function endlessEmptyChunks(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(new Uint8Array(0));
    },
  });
}

function callsTo(github: GithubFetch, predicate: (url: URL, init?: RequestInit) => boolean) {
  return github.calls.filter((call) => predicate(new URL(call.url), call.init));
}

function methodCalls(github: GithubFetch, method: string, path: string) {
  return callsTo(github, (url, init) => url.pathname === path && (init?.method ?? "GET").toUpperCase() === method);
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

function putBody(github: GithubFetch): Record<string, unknown> {
  const putCall = methodCalls(github, "PUT", SECRET_PATH)[0];
  return JSON.parse(String(putCall?.init?.body ?? "{}")) as Record<string, unknown>;
}

function authorizationOf(call: { init?: RequestInit }): string | null {
  const headers = call.init?.headers;
  return headers instanceof Headers
    ? headers.get("authorization")
    : ((headers as Record<string, string> | undefined)?.["Authorization"] ?? null);
}

// ---------------------------------------------------------------------------
// Read-only gate (§10.4)
// ---------------------------------------------------------------------------

describe("read-only gate (§10.4)", () => {
  it.each([
    ["PUT", "true"],
    ["PUT", "False"],
    ["PUT", "0"],
    ["DELETE", "true"],
    ["DELETE", "false "],
    ["DELETE", undefined],
  ] as const)("%s with PROXY_READ_ONLY=%s is 403 read_only before any token", async (method, flag) => {
    const github = world();
    const env = writeEnv({ PROXY_READ_ONLY: flag as string | undefined });
    const response = await call(method, `/v1/actions/secrets/${NAME}`, github, env, {
      ...(method === "PUT" ? { body: sealedBody(), headers: { "Content-Type": "application/json" } } : {}),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ error: "read_only" });
    expect(mintCalls(github)).toHaveLength(0);
    expect(methodCalls(github, "PUT", SECRET_PATH)).toHaveLength(0);
    expect(methodCalls(github, "DELETE", SECRET_PATH)).toHaveLength(0);
  });

  it("only the exact string false enables writes", async () => {
    const response = await put(world(), sealedBody(), writeEnv({ PROXY_READ_ONLY: "false" }));
    expect(response.status).toBe(204);
  });
});

it("does not proxy the repositories subresource (404, no upstream call)", async () => {
  const github = world();
  const response = await call("GET", `/v1/actions/secrets/${NAME}/repositories`, github);
  expect(response.status).toBe(404);
  expect(
    github.calls.filter((entry) => new URL(entry.url).pathname.startsWith(`${ORG_PATH}/actions/`)),
  ).toHaveLength(0);
});

// ---------------------------------------------------------------------------
// PUT
// ---------------------------------------------------------------------------

describe("PUT /v1/actions/secrets/{name} (§8.3, §9.2, §10.2)", () => {
  it("sealed write: policy -> fresh key -> PUT, 204, secrets:write token, revoke", async () => {
    const github = world();
    const response = await put(github);
    expect(response.status).toBe(204);
    expect(await response.text()).toBe("");
    expect(response.headers.get("Cache-Control")).toBe("no-store");

    expect(mintedPermissions(github)).toEqual({ metadata: "read", organization_secrets: "write" });
    expect(revokeCalls(github)).toHaveLength(1);

    // Order: policy GET, public key GET, then PUT.
    const actions = callsTo(github, (url) => url.pathname.startsWith(`${ORG_PATH}/actions/`)).map(
      (call) => `${call.init?.method ?? "GET"} ${new URL(call.url).pathname}`,
    );
    expect(actions).toEqual([
      `GET ${SECRET_PATH}`,
      `GET ${PUBLIC_KEY_PATH}`,
      `PUT ${SECRET_PATH}`,
    ]);

    expect(putBody(github)).toEqual({ encrypted_value: CIPHERTEXT_B64, key_id: KEY_ID, visibility: "all" });
    const putCall = methodCalls(github, "PUT", SECRET_PATH)[0];
    expect(authorizationOf(putCall ?? {})).toBe(`Bearer ${TEST_INSTALLATION_TOKEN}`);
    const text = await response.text();
    expect(text).not.toContain(CIPHERTEXT_B64);
  });

  it.each([
    ["all", undefined, "all", undefined],
    ["private", undefined, "private", undefined],
    ["selected", "[2, 10]", "selected", [2, 10]],
  ] as const)(
    "forwards the configured %s policy to the upstream PUT",
    async (visibility, selectedRaw, expectedVisibility, expectedIds) => {
      const env = writeEnv({
        SECRET_VISIBILITY: visibility,
        ...(selectedRaw === undefined ? {} : { SELECTED_REPOSITORY_IDS: selectedRaw }),
      });
      const github = world({
        upstream: (url, init) => {
          const method = (init?.method ?? "GET").toUpperCase();
          if (url.pathname === SECRET_PATH && method === "GET") {
            return jsonResponse({ visibility: expectedVisibility });
          }
          if (url.pathname === SECRET_PATH && method === "PUT") return new Response(null, { status: 204 });
          if (url.pathname === PUBLIC_KEY_PATH) return jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 });
          return jsonResponse({}, 500);
        },
        ...(visibility === "selected"
          ? { repositories: () => jsonResponse({ total_count: 2, repositories: [{ id: 2 }, { id: 10 }] }) }
          : {}),
      });
      const response = await put(github, sealedBody(), env);
      expect(response.status).toBe(204);
      const body = putBody(github);
      expect(body.encrypted_value).toBe(CIPHERTEXT_B64);
      expect(body.key_id).toBe(KEY_ID);
      expect(body.visibility).toBe(expectedVisibility);
      if (expectedIds === undefined) {
        expect(body).not.toHaveProperty("selected_repository_ids");
      } else {
        expect(body.selected_repository_ids).toEqual(expectedIds);
      }
    },
  );

  it("sends the configured policy on create (policy GET 404), selected ids included", async () => {
    const env = writeEnv({ SECRET_VISIBILITY: "selected", SELECTED_REPOSITORY_IDS: "[3, 4]" });
    const github = createGithubFetch({
      upstream: (url, init) => {
        const method = (init?.method ?? "GET").toUpperCase();
        if (url.pathname === PUBLIC_KEY_PATH) return jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 });
        if (url.pathname === SECRET_PATH && method === "GET") return jsonResponse({}, 404);
        if (url.pathname === SECRET_PATH && method === "PUT") return new Response(null, { status: 201 });
        return jsonResponse({}, 500);
      },
    });
    const response = await put(github, sealedBody(), env);
    expect(response.status).toBe(204);
    expect(putBody(github)).toEqual({
      encrypted_value: CIPHERTEXT_B64,
      key_id: KEY_ID,
      visibility: "selected",
      selected_repository_ids: [3, 4],
    });
    // No live repositories subresource for a secret that does not exist yet.
    expect(methodCalls(github, "GET", REPOSITORIES_PATH)).toHaveLength(0);
  });

  it("maps upstream PUT 201 (created) to the client's 204", async () => {
    const github = world({
      upstream: (url, init) => {
        const method = (init?.method ?? "GET").toUpperCase();
        if (url.pathname === PUBLIC_KEY_PATH) return jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 });
        if (url.pathname === SECRET_PATH && method === "GET") return jsonResponse({ visibility: "all" });
        if (url.pathname === SECRET_PATH && method === "PUT") return new Response(null, { status: 201 });
        return jsonResponse({}, 500);
      },
    });
    const response = await put(github);
    expect(response.status).toBe(204);
  });

  it("creates the secret when the policy GET is 404", async () => {
    const github = createGithubFetch({
      upstream: (url, init) => {
        const method = (init?.method ?? "GET").toUpperCase();
        if (url.pathname === PUBLIC_KEY_PATH) return jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 });
        if (url.pathname === SECRET_PATH && method === "GET") return jsonResponse({}, 404);
        if (url.pathname === SECRET_PATH && method === "PUT") return new Response(null, { status: 201 });
        return jsonResponse({}, 500);
      },
    });
    const response = await put(github);
    expect(response.status).toBe(204);
  });

  it("is 409 policy_mismatch and does not fetch the key or PUT", async () => {
    const github = world({ upstream: (url, init) => ((init?.method ?? "GET") === "GET" && url.pathname === SECRET_PATH ? jsonResponse({ visibility: "private" }) : jsonResponse({}, 500)) });
    const response = await put(github);
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: "policy_mismatch" });
    expect(methodCalls(github, "GET", PUBLIC_KEY_PATH)).toHaveLength(0);
    expect(methodCalls(github, "PUT", SECRET_PATH)).toHaveLength(0);
    expect(revokeCalls(github)).toHaveLength(1); // token was minted: revoke in finally
  });

  it("is 409 policy_mismatch when selected repository ids differ", async () => {
    const env = writeEnv({
      SECRET_VISIBILITY: "selected",
      SELECTED_REPOSITORY_IDS: "[1,2]",
    });
    const github = world({
      upstream: (url, init) =>
        (init?.method ?? "GET") === "GET" && url.pathname === SECRET_PATH ? jsonResponse({ visibility: "selected" }) : jsonResponse({}, 500),
      repositories: () => jsonResponse({ total_count: 1, repositories: [{ id: 1 }] }),
    });
    const response = await put(github, sealedBody(), env);
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: "policy_mismatch" });
  });

  it("is 409 key_mismatch with the current key_id as a string, and does not PUT", async () => {
    const github = world({
      upstream: (url) => (url.pathname === PUBLIC_KEY_PATH ? jsonResponse({ key_id: ROTATED_KEY_ID, key: PUBLIC_KEY_B64 }) : jsonResponse({ visibility: "all" })),
    });
    const response = await put(github);
    expect(response.status).toBe(409);
    const body = (await response.json()) as { error: string; key_id: string; request_id: string };
    expect(body.error).toBe("key_mismatch");
    expect(body.key_id).toBe(ROTATED_KEY_ID);
    expect(typeof body.key_id).toBe("string");
    expect(body.request_id).toBe(response.headers.get("X-Request-Id"));
    expect(methodCalls(github, "PUT", SECRET_PATH)).toHaveLength(0);
  });

  it("always forces a fresh public key, even when the cache is warm", async () => {
    const cache = new PublicKeyCache();
    const github = world();
    const env = writeEnv();
    // First GET fills the cache.
    const first = await handleRequest(bearerRequest("/v1/actions/secrets/public-key"), env, { fetchImpl: github.fetchImpl, publicKeyCache: cache });
    expect(first.status).toBe(200);
    const second = await handleRequest(bearerRequest("/v1/actions/secrets/public-key"), env, { fetchImpl: github.fetchImpl, publicKeyCache: cache });
    expect(second.status).toBe(200);
    expect(methodCalls(github, "GET", PUBLIC_KEY_PATH)).toHaveLength(1); // cached
    // PUT ignores the cache.
    const putResponse = await handleRequest(
      bearerRequest(`/v1/actions/secrets/${NAME}`, TEST_TOKEN, {
        method: "PUT",
        body: sealedBody(),
        headers: { "Content-Type": "application/json" },
      }),
      env,
      { fetchImpl: github.fetchImpl, publicKeyCache: cache },
    );
    expect(putResponse.status).toBe(204);
    expect(methodCalls(github, "GET", PUBLIC_KEY_PATH)).toHaveLength(2);
  });

  it.each([
    ["plaintext value", sealedBody({ value: "PLAINTEXT_CANARY" })],
    ["plaintext secret", sealedBody({ secret: "PLAINTEXT_CANARY" })],
    ["name field", sealedBody({ name: NAME })],
    ["visibility field", sealedBody({ visibility: "all" })],
    ["unknown field", sealedBody({ extra: 1 })],
    ["duplicate key", `{"encrypted_value":"${CIPHERTEXT_B64}","key_id":"${KEY_ID}","key_id":"1"}`],
    ["short ciphertext", sealedBody({ encrypted_value: btoa(String.fromCharCode(...new Uint8Array(47).fill(9))) })],
    ["url-safe ciphertext", sealedBody({ encrypted_value: URL_SAFE_CIPHERTEXT_B64 })],
    ["numeric key_id", sealedBody({ key_id: 568250167242205012 })],
    ["missing key_id", JSON.stringify({ encrypted_value: CIPHERTEXT_B64 })],
    ["not json", "{nope"],
  ])("rejects %s with a generic 400 before minting", async (_label, body) => {
    const github = world();
    const response = await put(github, body);
    expect(response.status).toBe(400);
    const text = await response.text();
    expect(JSON.parse(text)).toMatchObject({ error: "invalid_request" });
    expect(text).not.toContain("PLAINTEXT_CANARY");
    expect(text).not.toContain(CIPHERTEXT_B64);
    expect(mintCalls(github)).toHaveLength(0);
  });

  it("accepts exactly 16 KiB and rejects 16 KiB + 1 with 413", async () => {
    const base = sealedBody();
    const exactly = base + " ".repeat(16 * 1024 - base.length);
    expect(new TextEncoder().encode(exactly).length).toBe(16 * 1024);
    const ok = await put(world(), exactly);
    expect(ok.status).toBe(204);

    const over = base + " ".repeat(16 * 1024 + 1 - base.length);
    const github = world();
    const tooLarge = await put(github, over);
    expect(tooLarge.status).toBe(413);
    expect(await tooLarge.json()).toMatchObject({ error: "payload_too_large" });
    expect(mintCalls(github)).toHaveLength(0);
  });

  it("rejects a body larger than 16 KiB streamed without a usable Content-Length", async () => {
    const github = world();
    const chunk = new Uint8Array(8 * 1024).fill(0x20);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(sealedBody()));
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      },
    });
    const init: RequestInit & { duplex: "half" } = {
      method: "PUT",
      body: stream,
      duplex: "half",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${TEST_TOKEN}` },
    };
    const response = await handleRequest(
      new Request(`https://proxy.example/v1/actions/secrets/${NAME}`, init),
      writeEnv(),
      { fetchImpl: github.fetchImpl },
    );
    expect(response.status).toBe(413);
    expect(mintCalls(github)).toHaveLength(0);
  });

  it("rejects an endless stream of zero-length chunks instead of reading forever", async () => {
    const github = world();
    const response = await putStream(github, endlessEmptyChunks());
    expect(response.status).toBe(413);
    expect(await response.json()).toMatchObject({ error: "payload_too_large" });
    expect(mintCalls(github)).toHaveLength(0);
  });

  it("tolerates the empty-chunk budget before a valid body", async () => {
    const empties = Array.from({ length: MAX_REQUEST_BODY_EMPTY_CHUNKS }, () => new Uint8Array(0));
    const response = await putStream(world(), streamOf([...empties, new TextEncoder().encode(sealedBody())]));
    expect(response.status).toBe(204);
  });

  it("rejects one zero-length chunk over the budget", async () => {
    const github = world();
    const empties = Array.from({ length: MAX_REQUEST_BODY_EMPTY_CHUNKS + 1 }, () => new Uint8Array(0));
    const response = await putStream(github, streamOf([...empties, new TextEncoder().encode(sealedBody())]));
    expect(response.status).toBe(413);
    expect(mintCalls(github)).toHaveLength(0);
  });

  it.each([
    ["missing content type", {}],
    ["text/plain", { "Content-Type": "text/plain" }],
    ["wrong charset", { "Content-Type": "application/json; charset=iso-8859-1" }],
    ["form data", { "Content-Type": "multipart/form-data" }],
  ])("is 415 for %s", async (_label, headers) => {
    const github = world();
    const response = await put(github, sealedBody(), writeEnv(), headers);
    expect(response.status).toBe(415);
    expect(await response.json()).toMatchObject({ error: "unsupported_media_type" });
    expect(mintCalls(github)).toHaveLength(0);
  });

  it.each([
    "application/json; charset=utf-8",
    "application/json;charset=UTF-8",
    'application/json; charset="utf-8"; foo=bar',
  ])("accepts the media type %s", async (contentType) => {
    const response = await put(world(), sealedBody(), writeEnv(), { "Content-Type": contentType });
    expect(response.status).toBe(204);
  });

  it.each([
    [422, 400, "invalid_request"],
    [500, 502, "upstream_error"],
    [403, 502, "upstream_error"],
    [302, 502, "upstream_error"],
    [429, 503, "upstream_rate_limited"],
  ])("maps upstream PUT %i to %i %s", async (upstreamStatus, status, code) => {
    const github = world({
      upstream: (url, init) => {
        if (init?.method === "PUT") {
          const headers: Record<string, string> = upstreamStatus === 429 ? { "Retry-After": "120" } : {};
          return jsonResponse({ message: "UPSTREAM_CANARY" }, upstreamStatus, headers);
        }
        return url.pathname === PUBLIC_KEY_PATH
          ? jsonResponse({ key_id: KEY_ID, key: PUBLIC_KEY_B64 })
          : jsonResponse({ visibility: "all" });
      },
    });
    const response = await put(github);
    expect(response.status).toBe(status);
    const text = await response.text();
    expect(JSON.parse(text)).toMatchObject({ error: code });
    expect(text).not.toContain("UPSTREAM_CANARY");
    if (upstreamStatus === 429) expect(response.headers.get("Retry-After")).toBe("60");
  });

  it("is 502 when the fresh public key cannot be fetched", async () => {
    const github = world({ upstream: (url) => (url.pathname === PUBLIC_KEY_PATH ? jsonResponse({}, 500) : jsonResponse({ visibility: "all" })) });
    const response = await put(github);
    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({ error: "upstream_error" });
    expect(methodCalls(github, "PUT", SECRET_PATH)).toHaveLength(0);
  });

  it("is 502 for an upstream public key with an invalid key_id", async () => {
    const github = world({ upstream: (url) => (url.pathname === PUBLIC_KEY_PATH ? jsonResponse({ key_id: "abc", key: PUBLIC_KEY_B64 }) : jsonResponse({ visibility: "all" })) });
    const response = await put(github);
    expect(response.status).toBe(502);
  });

  it("rejects a name outside the allowlist before minting", async () => {
    const github = world();
    const response = await call("PUT", "/v1/actions/secrets/NOT_ALLOWED", github, writeEnv(), {
      body: sealedBody(),
      headers: { "Content-Type": "application/json" },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toMatchObject({ error: "name_not_allowed" });
    expect(mintCalls(github)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

describe("DELETE /v1/actions/secrets/{name} (§10.2, §11.4)", () => {
  function deleteWorld(preGet: () => Response, onDelete: () => Response): GithubFetch {
    return createGithubFetch({
      upstream: (url, init) => {
        if (url.pathname !== SECRET_PATH) return jsonResponse({}, 404);
        return (init?.method ?? "GET") === "DELETE" ? onDelete() : preGet();
      },
    });
  }

  it("pre-GET 200 + DELETE 204 -> 204, secrets:write token, revoke", async () => {
    const github = deleteWorld(
      () => jsonResponse({ name: NAME, visibility: "all" }),
      () => new Response(null, { status: 204 }),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(response.status).toBe(204);
    expect(await response.text()).toBe("");
    expect(mintedPermissions(github)).toEqual({ metadata: "read", organization_secrets: "write" });
    expect(methodCalls(github, "GET", SECRET_PATH)).toHaveLength(1);
    expect(methodCalls(github, "DELETE", SECRET_PATH)).toHaveLength(1);
    expect(revokeCalls(github)).toHaveLength(1);
  });

  it("pre-GET 404 + DELETE 404 -> 204 (already absent)", async () => {
    const github = deleteWorld(
      () => jsonResponse({}, 404),
      () => jsonResponse({}, 404),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(response.status).toBe(204);
  });

  it("pre-GET 200 + DELETE 404 is a 502 race, never a fake 204", async () => {
    const github = deleteWorld(
      () => jsonResponse({ name: NAME }),
      () => jsonResponse({}, 404),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({ error: "upstream_error" });
  });

  it("pre-GET 500 -> 502 without DELETE", async () => {
    const github = deleteWorld(
      () => jsonResponse({ message: "boom" }, 500),
      () => new Response(null, { status: 204 }),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(response.status).toBe(502);
    expect(methodCalls(github, "DELETE", SECRET_PATH)).toHaveLength(0);
  });

  it("DELETE 429 -> 503 upstream_rate_limited", async () => {
    const github = deleteWorld(
      () => jsonResponse({ name: NAME }),
      () => jsonResponse({}, 429, { "Retry-After": "5" }),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("5");
    expect(await response.json()).toMatchObject({ error: "upstream_rate_limited" });
  });

  it("revokes the token even when the upstream fails", async () => {
    const github = deleteWorld(
      () => jsonResponse({}, 500),
      () => jsonResponse({}, 500),
    );
    await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    expect(revokeCalls(github)).toHaveLength(1);
  });

  it("never leaks the upstream body or the installation token", async () => {
    const github = deleteWorld(
      () => jsonResponse({ message: "UPSTREAM_CANARY" }, 500),
      () => jsonResponse({}, 500),
    );
    const response = await call("DELETE", `/v1/actions/secrets/${NAME}`, github);
    const text = await response.text();
    expect(text).not.toContain("UPSTREAM_CANARY");
    expect(text).not.toContain(TEST_INSTALLATION_TOKEN);
    expect(text).not.toContain(TEST_TOKEN);
  });
});

// ---------------------------------------------------------------------------
// No secret leakage on the write path (§13.1)
// ---------------------------------------------------------------------------

describe("no sealed body leakage in logs (§13.1)", () => {
  it("never logs the sealed request body, the plaintext canary or the token", async () => {
    const captured: string[] = [];
    const originals = { log: console.log, warn: console.warn, error: console.error, info: console.info, debug: console.debug };
    for (const name of ["log", "warn", "error", "info", "debug"] as const) {
      console[name] = (...args: unknown[]) => {
        captured.push(args.map((arg) => (typeof arg === "string" ? arg : JSON.stringify(arg))).join(" "));
      };
    }
    try {
      const accepted = await put(world());
      expect(accepted.status).toBe(204);
      const rejected = await put(world(), sealedBody({ value: "PLAINTEXT_CANARY" }));
      expect(rejected.status).toBe(400);
    } finally {
      for (const name of ["log", "warn", "error", "info", "debug"] as const) console[name] = originals[name];
    }
    const joined = captured.join("\n");
    expect(joined).not.toContain(CIPHERTEXT_B64);
    expect(joined).not.toContain("PLAINTEXT_CANARY");
    expect(joined).not.toContain(TEST_INSTALLATION_TOKEN);
    expect(joined).not.toContain(TEST_TOKEN);
  });
});
