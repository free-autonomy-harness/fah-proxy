import { describe, expect, it } from "vitest";
import { authenticate, parseBearerToken, scopesAllowed } from "../src/auth";
import { UPSTREAM_MAX_RESPONSE_BYTES } from "../src/upstream";
import {
  TEST_OWNER_ID,
  TEST_OWNER_LOGIN,
  TEST_TOKEN,
  bearerRequest,
  createGithubFetch,
  jsonResponse,
  prefixedToken,
  request,
  validConfig,
} from "./helpers";

const config = validConfig();

function headersWith(value: string | string[]): Headers {
  const headers = new Headers();
  if (Array.isArray(value)) {
    // Mirrors how Workers merges repeated Authorization headers.
    headers.set("Authorization", value.join(", "));
  } else {
    headers.set("Authorization", value);
  }
  return headers;
}

describe("parseBearerToken (§5.2)", () => {
  it("accepts exactly one Bearer token (scheme case-insensitive)", () => {
    expect(parseBearerToken(headersWith(`Bearer ${TEST_TOKEN}`))).toEqual({ ok: true, token: TEST_TOKEN });
    expect(parseBearerToken(headersWith(`bearer ${TEST_TOKEN}`))).toEqual({ ok: true, token: TEST_TOKEN });
  });

  it("rejects a missing header with 401", () => {
    const result = parseBearerToken(new Headers());
    expect(result).toEqual({ ok: false, result: { ok: false, status: 401, code: "unauthorized", reason: "unauthenticated" } });
  });

  it("rejects multiple merged Authorization headers with 400", () => {
    const result = parseBearerToken(headersWith([`Bearer ${TEST_TOKEN}`, `Bearer ${TEST_TOKEN}`]));
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.result).toMatchObject({ status: 400, code: "invalid_request" });
  });

  it.each([["Basic dXNlcjpwYXNz"], ["token abc"], ["Bot abc"], ["Bearer"], ["Bearer  two-spaces"], ["Bearer a b"]])(
    "rejects malformed header %s with 401",
    (value) => {
      const result = parseBearerToken(headersWith(value));
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.result).toMatchObject({ status: 401, code: "unauthorized" });
    },
  );

  it("rejects control characters in the token", () => {
    const stub = { get: () => "Bearer abc\u0000def" } as unknown as Headers;
    const result = parseBearerToken(stub);
    expect(result.ok).toBe(false);
  });

  it.each([[prefixedToken("installation")], [prefixedToken("refresh")]])(
    "rejects installation/refresh tokens (%s) before any upstream call",
    async (token) => {
      const github = createGithubFetch();
      const result = await authenticate(bearerRequest("/v1/whoami", token), config, github.fetchImpl);
      expect(result).toMatchObject({ ok: false, status: 401, code: "unauthorized" });
      expect(github.calls).toHaveLength(0);
    },
  );
});

describe("authenticate: request shape (§5.2)", () => {
  it.each([["access_token"], ["token"], ["auth"], ["authorization"], ["code"]])(
    "rejects token in query (?%s=) with 400",
    async (param) => {
      const github = createGithubFetch();
      const result = await authenticate(
        request(`/v1/whoami?${param}=${TEST_TOKEN}`, { headers: { Authorization: `Bearer ${TEST_TOKEN}` } }),
        config,
        github.fetchImpl,
      );
      expect(result).toMatchObject({ ok: false, status: 400, code: "invalid_request" });
      expect(github.calls).toHaveLength(0);
    },
  );

  it("rejects any Cookie header with 400 and never reads it", async () => {
    const github = createGithubFetch();
    const result = await authenticate(
      request("/v1/whoami", { headers: { Authorization: `Bearer ${TEST_TOKEN}`, Cookie: `session=${TEST_TOKEN}` } }),
      config,
      github.fetchImpl,
    );
    expect(result).toMatchObject({ ok: false, status: 400, code: "invalid_request" });
    expect(github.calls).toHaveLength(0);
  });
});

describe("authenticate: GET /user checks (§5.3)", () => {
  it("accepts the owner with numeric id", async () => {
    const github = createGithubFetch();
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result).toEqual({ ok: true, user: { id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN } });
    expect(github.calls.map((call) => new URL(call.url).pathname)).toEqual([
      "/user",
      `/orgs/${config.githubOrg}/members/${TEST_OWNER_LOGIN}`,
      `/orgs/${config.githubOrg}/memberships/${TEST_OWNER_LOGIN}`,
    ]);
    for (const call of github.calls) expect(call.init?.redirect).toBe("manual");
  });

  it("accepts application/json with parameters", async () => {
    const github = createGithubFetch({ user: () => jsonResponse({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, type: "User" }, 200, { "Content-Type": "application/json; charset=utf-8" }) });
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result.ok).toBe(true);
  });

  it.each([
    ["upstream 500", { user: () => jsonResponse({ message: "boom" }, 500) }],
    ["upstream 3xx", { user: () => new Response(null, { status: 302, headers: { Location: "https://evil.example" } }) }],
    ["non-JSON content type", { user: () => new Response("<html></html>", { status: 200, headers: { "Content-Type": "text/html" } }) }],
    ["invalid JSON", { user: () => new Response("{oops", { status: 200, headers: { "Content-Type": "application/json" } }) }],
    ["bot account", { user: () => jsonResponse({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, type: "Bot" }) }],
    ["string id", { user: () => jsonResponse({ id: String(TEST_OWNER_ID), login: TEST_OWNER_LOGIN, type: "User" }) }],
    ["float id", { user: () => jsonResponse({ id: TEST_OWNER_ID + 0.5, login: TEST_OWNER_LOGIN, type: "User" }) }],
    ["other owner", { user: () => jsonResponse({ id: TEST_OWNER_ID + 1, login: TEST_OWNER_LOGIN, type: "User" }) }],
    ["empty login", { user: () => jsonResponse({ id: TEST_OWNER_ID, login: "", type: "User" }) }],
  ])("rejects %s with 401", async (_label, script) => {
    const github = createGithubFetch(script);
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result).toMatchObject({ ok: false, status: 401, code: "unauthorized" });
  });

  it("rejects a network failure with 401", async () => {
    const fetchImpl = (async () => {
      throw new Error("network down");
    }) as typeof fetch;
    const result = await authenticate(bearerRequest(), config, fetchImpl);
    expect(result).toMatchObject({ ok: false, status: 401, code: "unauthorized" });
  });
});

describe("authenticate: scopes (§5.6)", () => {
  it("allows no scope header (fine-grained token) and read:org", () => {
    expect(scopesAllowed(null)).toBe(true);
    expect(scopesAllowed("read:org")).toBe(true);
    expect(scopesAllowed("")).toBe(true);
  });

  it.each([["admin:org"], ["repo"], ["read:org, repo"], ["delete_repo"], ["read:org,admin:org"]])(
    "rejects scopes outside {read:org}: %s",
    async (scopes) => {
      const github = createGithubFetch({ user: () => jsonResponse({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, type: "User" }, 200, { "X-OAuth-Scopes": scopes }) });
      const result = await authenticate(bearerRequest(), config, github.fetchImpl);
      expect(result).toMatchObject({ ok: false, status: 403, code: "forbidden", reason: "insufficient_scopes" });
      // Org calls never happen after a scope reject.
      expect(github.calls).toHaveLength(1);
    },
  );
});

describe("authenticate: org membership (§5.4)", () => {
  it.each([
    ["members redirect", { members: () => new Response(null, { status: 302, headers: { Location: "https://evil.example" } }) }],
    ["members 404", { members: () => jsonResponse({ message: "Not Found" }, 404) }],
    ["members 500", { members: () => jsonResponse({ message: "boom" }, 500) }],
  ])("rejects %s with 403", async (_label, script) => {
    const github = createGithubFetch(script);
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result).toMatchObject({ ok: false, status: 403, code: "forbidden", reason: "not_org_admin" });
  });

  it.each([
    ["pending", { state: "pending", role: "admin" }],
    ["member role", { state: "active", role: "member" }],
    ["inactive", { state: "inactive", role: "admin" }],
  ])("rejects membership %s with 403", async (_label, body) => {
    const github = createGithubFetch({ membership: () => jsonResponse(body) });
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result).toMatchObject({ ok: false, status: 403, code: "forbidden", reason: "not_org_admin" });
  });

  it("rejects membership 404 with 403", async () => {
    const github = createGithubFetch({ membership: () => jsonResponse({ message: "Not Found" }, 404) });
    const result = await authenticate(bearerRequest(), config, github.fetchImpl);
    expect(result).toMatchObject({ ok: false, status: 403, code: "forbidden" });
  });

  it("rejects oversized /user and /memberships responses (>1 MiB) and passes an AbortSignal", async () => {
    const oversizedUser = new Response("x".repeat(UPSTREAM_MAX_RESPONSE_BYTES + 1), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
    const githubUser = createGithubFetch({ user: () => oversizedUser });
    expect(await authenticate(bearerRequest(), config, githubUser.fetchImpl)).toMatchObject({
      ok: false,
      status: 401,
      code: "unauthorized",
      reason: "unauthenticated",
    });
    expect(githubUser.calls[0]?.init?.signal).toBeInstanceOf(AbortSignal);

    const oversizedMembership = new Response("x".repeat(UPSTREAM_MAX_RESPONSE_BYTES + 1), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
    const githubMembership = createGithubFetch({ membership: () => oversizedMembership });
    expect(await authenticate(bearerRequest(), config, githubMembership.fetchImpl)).toMatchObject({
      ok: false,
      status: 403,
      code: "forbidden",
      reason: "not_org_admin",
    });
    expect(githubMembership.calls[2]?.init?.signal).toBeInstanceOf(AbortSignal);
  });
});
