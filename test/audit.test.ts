import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AUDIT_FIELDS, AuditRecord, policyHash, routeFacts, type AuditEvent } from "../src/audit";
import type { Env } from "../src/config";
import { handleRequest } from "../src/index";
import {
  TEST_INSTALLATION_TOKEN,
  TEST_ORG,
  TEST_ORIGIN,
  TEST_OWNER_ID,
  TEST_OWNER_LOGIN,
  TEST_TOKEN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  request,
  validEnv,
} from "./helpers";

// §13.2 transcribed independently of the implementation: the schema test must
// not pass just because the implementation and its own constant agree.
const SPEC_AUDIT_FIELDS: readonly (keyof AuditEvent)[] = [
  "ts",
  "request_id",
  "route",
  "method",
  "org",
  "actor_id",
  "actor_login",
  "resource_type",
  "resource_name",
  "action",
  "outcome",
  "http_status",
  "upstream_status",
  "reason",
  "key_id",
  "policy_hash",
  "resource_existed",
  "result_count",
  "duration_ms",
  "cf_ray",
];

const ORG_PATH = `/orgs/${TEST_ORG}`;
const VARIABLES_PATH = `${ORG_PATH}/actions/variables`;
const SECRETS_PATH = `${ORG_PATH}/actions/secrets`;
const SECRET_PATH = `${SECRETS_PATH}/NVIDIA_API_KEY_1`;
const SECRET_ROUTE = "/v1/actions/secrets/NVIDIA_API_KEY_1";
const VARIABLE_ROUTE = "/v1/actions/variables/NVIDIA_API_KEY_1";
const VARIABLE_VALUE_CANARY = "VARIABLE_VALUE_CANARY";
const UPSTREAM_BODY_CANARY = "UPSTREAM_BODY_CANARY";
const PUBLIC_KEY_B64 = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const CIPHERTEXT_B64 = btoa(String.fromCharCode(...new Uint8Array(64).fill(9)));

function sha256Hex(input: string): string {
  return createHash("sha256").update(input).digest("hex").slice(0, 16);
}

function sealedBody(keyId = "111"): string {
  return JSON.stringify({ encrypted_value: CIPHERTEXT_B64, key_id: keyId });
}

function testEnv(overrides: Partial<Env> = {}): Env {
  return validEnv({
    ALLOWED_SECRET_NAMES: '["NVIDIA_API_KEY_1","OTHER_KEY"]',
    RATE_LIMITER: createFakeRateLimiter().namespace,
    ...overrides,
  });
}

// ---------------------------------------------------------------------------
// Console capture: the audit is the only console.log source.
// ---------------------------------------------------------------------------

interface ConsoleCapture {
  lines: string[];
  events(): AuditEvent[];
  restore(): void;
}

function captureConsole(): ConsoleCapture {
  const lines: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map((arg) => (typeof arg === "string" ? arg : String(arg))).join(" "));
  };
  return {
    lines,
    events: () => lines.map((line) => JSON.parse(line) as AuditEvent),
    restore: () => {
      console.log = original;
    },
  };
}

async function runCaptured(run: () => Promise<unknown>): Promise<{ events: AuditEvent[]; lines: string[] }> {
  const capture = captureConsole();
  try {
    await run();
  } finally {
    capture.restore();
  }
  return { events: capture.events(), lines: capture.lines };
}

async function oneEvent(run: () => Promise<Response>): Promise<{ event: AuditEvent; response: Response }> {
  let response!: Response;
  const { events } = await runCaptured(async () => {
    response = await run();
  });
  expect(events).toHaveLength(1);
  const event = events[0];
  if (event === undefined) throw new Error("no audit event");
  return { event, response };
}

/** §13.2 schema: exact field set, types and nullability. */
function expectSchema(event: AuditEvent): void {
  expect([...AUDIT_FIELDS].sort()).toEqual([...SPEC_AUDIT_FIELDS].sort());
  expect(Object.keys(event).sort()).toEqual([...SPEC_AUDIT_FIELDS].sort());
  expect(new Date(event.ts).toISOString()).toBe(event.ts);
  expect(event.request_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  expect(typeof event.route).toBe("string");
  expect(event.route.length).toBeGreaterThan(0);
  expect(typeof event.method).toBe("string");
  expect(event.method).toBe(event.method.toUpperCase());
  expect(event.org === null || typeof event.org === "string").toBe(true);
  expect(event.actor_id === null || Number.isSafeInteger(event.actor_id)).toBe(true);
  expect(event.actor_login === null || typeof event.actor_login === "string").toBe(true);
  expect(["variable", "secret", "none"]).toContain(event.resource_type);
  expect(event.resource_name === null || typeof event.resource_name === "string").toBe(true);
  expect(["read", "write", "delete", "auth", "preflight", "none"]).toContain(event.action);
  expect(["ok", "error"]).toContain(event.outcome);
  expect(Number.isInteger(event.http_status)).toBe(true);
  expect(event.upstream_status === null || Number.isInteger(event.upstream_status)).toBe(true);
  expect(event.reason === null || typeof event.reason === "string").toBe(true);
  expect(event.key_id === null || typeof event.key_id === "string").toBe(true);
  expect(event.policy_hash === null || /^[0-9a-f]{16}$/.test(event.policy_hash)).toBe(true);
  expect(event.resource_existed === null || typeof event.resource_existed === "boolean").toBe(true);
  expect(event.result_count === null || Number.isSafeInteger(event.result_count)).toBe(true);
  expect(Number.isInteger(event.duration_ms)).toBe(true);
  expect(event.duration_ms).toBeGreaterThanOrEqual(0);
  expect(event.cf_ray === null || typeof event.cf_ray === "string").toBe(true);
  // Outcome follows the status; success never carries a failure reason. The
  // one exception is the separate token_revoke_failed event (§13.2): it is an
  // error event that reports the client's http_status.
  if (event.reason === "token_revoke_failed") {
    expect(event.outcome).toBe("error");
  } else {
    expect(event.outcome).toBe(event.http_status >= 400 ? "error" : "ok");
    if (event.outcome === "ok") expect(event.reason).toBeNull();
    else expect(event.reason).not.toBeNull();
  }
}

// ---------------------------------------------------------------------------
// Unit: the record itself.
// ---------------------------------------------------------------------------

describe("AuditRecord (§13.2)", () => {
  it("emits exactly the documented field set with explicit nulls", () => {
    let nowMs = 1_000;
    const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "get", null, () => nowMs);
    record.setRoute("GET", { path: "/v1/actions/variables/{name}" });
    nowMs = 1_087;
    const event = record.toEvent(200);

    expect(Object.keys(event).sort()).toEqual([...AUDIT_FIELDS].sort());
    expect(event.ts).toBe(new Date(1_087).toISOString());
    expect(event.method).toBe("GET");
    expect(event.route).toBe("GET /v1/actions/variables/{name}");
    expect(event.duration_ms).toBe(87);
    for (const field of [
      "org",
      "actor_id",
      "actor_login",
      "resource_name",
      "upstream_status",
      "reason",
      "key_id",
      "policy_hash",
      "resource_existed",
      "result_count",
      "cf_ray",
    ] as const) {
      expect(event[field], field).toBeNull();
    }
    expectSchema(event);
  });

  it("keeps a failure reason only for error statuses", () => {
    const record = new AuditRecord("rid", "GET", null);
    record.setReason("upstream_error");
    expect(record.toEvent(200).reason).toBeNull();
    expect(record.toEvent(502).reason).toBe("upstream_error");
  });

  it("keeps the event with explicit markers when the clock is not finite", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "GET", null, () => bad);
      const event = record.toEvent(200);
      expect(event.ts).toBe(new Date(0).toISOString());
      expect(event.duration_ms).toBe(0);
      expectSchema(event);
    }
  });

  it("normalizes a non-finite http status instead of serializing null", () => {
    const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "GET", null, () => 1_000);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const event = record.toEvent(bad);
      expect(event.http_status).toBe(500);
      expect(event.outcome).toBe("error");
      expect(event.reason).toBe("internal_error");
      expect(JSON.parse(JSON.stringify(event))).toEqual(event);
      expectSchema(event);
    }
  });

  it("keeps a caller-provided reason when the status is normalized", () => {
    const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "GET", null, () => 1_000);
    record.setReason("upstream_error");
    const event = record.toEvent(Number.NaN);
    expect(event.http_status).toBe(500);
    expect(event.reason).toBe("upstream_error");
  });

  it("emit writes one valid line even for non-finite values", () => {
    const capture = captureConsole();
    try {
      const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "GET", null, () => Number.NaN);
      record.emit(Number.NaN);
    } finally {
      capture.restore();
    }
    expect(capture.lines).toHaveLength(1);
    const line = capture.lines[0];
    if (line === undefined) throw new Error("no audit event");
    const event = JSON.parse(line) as AuditEvent;
    expect(event.http_status).toBe(500);
    expect(event.reason).toBe("internal_error");
    expectSchema(event);
  });

  it("the token revoke event normalizes non-finite values too", () => {
    const capture = captureConsole();
    try {
      const record = new AuditRecord("00000000-0000-4000-8000-000000000000", "DELETE", null, () => Number.POSITIVE_INFINITY);
      record.emitTokenRevokeFailure(Number.NaN, Number.POSITIVE_INFINITY);
    } finally {
      capture.restore();
    }
    expect(capture.lines).toHaveLength(1);
    const line = capture.lines[0];
    if (line === undefined) throw new Error("no audit event");
    const event = JSON.parse(line) as AuditEvent;
    expect(event.ts).toBe(new Date(0).toISOString());
    expect(event.duration_ms).toBe(0);
    expect(event.upstream_status).toBeNull();
    expect(event.http_status).toBe(500);
    expect(event.reason).toBe("token_revoke_failed");
    expectSchema(event);
  });

  it("derives non-secret facts from route templates", () => {
    expect(routeFacts("GET /v1/actions/secrets/{name}")).toEqual({ resourceType: "secret", action: "read" });
    expect(routeFacts("PUT /v1/actions/secrets/{name}")).toEqual({ resourceType: "secret", action: "write" });
    expect(routeFacts("DELETE /v1/actions/secrets/{name}")).toEqual({ resourceType: "secret", action: "delete" });
    expect(routeFacts("GET /v1/actions/variables/{name}")).toEqual({ resourceType: "variable", action: "read" });
    expect(routeFacts("OPTIONS /v1/whoami")).toEqual({ resourceType: "none", action: "preflight" });
    expect(routeFacts("GET /v1/whoami")).toEqual({ resourceType: "none", action: "auth" });
    expect(routeFacts("unknown")).toEqual({ resourceType: "none", action: "none" });
  });
});

describe("policy_hash (§13.2)", () => {
  it("sorts ids numerically and ignores them unless visibility is selected", async () => {
    expect(await policyHash("selected", [10, 2, 1])).toBe(sha256Hex("selected\n1,2,10"));
    expect(await policyHash("selected", [])).toBe(sha256Hex("selected\n"));
    expect(await policyHash("all", [10, 2, 1])).toBe(sha256Hex("all\n"));
    expect(await policyHash("private", [10])).toBe(sha256Hex("private\n"));
  });

  it("is not the lexicographic order", async () => {
    expect(await policyHash("selected", [10, 2, 1])).not.toBe(sha256Hex("selected\n10,2,1"));
    expect(await policyHash("selected", [10, 2, 1])).not.toBe(sha256Hex("selected\n1,10,2"));
  });
});

// ---------------------------------------------------------------------------
// Integration through the Worker.
// ---------------------------------------------------------------------------

describe("audit events through the Worker (§13.2)", () => {
  it("emits exactly one event for a successful read, with cf-ray and no value", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? jsonResponse({
              name: "NVIDIA_API_KEY_1",
              value: VARIABLE_VALUE_CANARY,
              created_at: "2026-12-01T00:00:00Z",
              updated_at: "2026-12-02T00:00:00Z",
            })
          : jsonResponse({ message: "not found" }, 404),
    });

    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest("/v1/actions/variables/NVIDIA_API_KEY_1", TEST_TOKEN, { headers: { "cf-ray": "8f-abc" } }),
        testEnv(),
        { fetchImpl: github.fetchImpl },
      ),
    );

    expect(response.status).toBe(200);
    expectSchema(event);
    expect(event).toMatchObject({
      route: "GET /v1/actions/variables/{name}",
      method: "GET",
      org: TEST_ORG,
      actor_id: TEST_OWNER_ID,
      actor_login: TEST_OWNER_LOGIN,
      resource_type: "variable",
      resource_name: "NVIDIA_API_KEY_1",
      action: "read",
      outcome: "ok",
      http_status: 200,
      upstream_status: 200,
      reason: null,
      key_id: null,
      policy_hash: null,
      resource_existed: null,
      result_count: null,
      cf_ray: "8f-abc",
    });
    expect(event.request_id).toBe(response.headers.get("X-Request-Id"));
    expect(JSON.stringify(event)).not.toContain(VARIABLE_VALUE_CANARY);
  });

  it("records result_count and the upstream status for a list route", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === VARIABLES_PATH
          ? jsonResponse({
              total_count: 2,
              variables: [
                { name: "NVIDIA_API_KEY_1", created_at: "a", updated_at: "b" },
                { name: "OTHER_KEY", created_at: "a", updated_at: "b" },
              ],
            })
          : jsonResponse({}, 404),
    });

    const { event } = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/variables"), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(event.result_count).toBe(2);
    expect(event.upstream_status).toBe(200);
    expect(event.resource_name).toBeNull();
  });

  it("keeps key_id a string and never audits the public key itself", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ key_id: "568250167242205012", key: PUBLIC_KEY_B64 }),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/secrets/public-key"), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(response.status).toBe(200);
    expect(event.key_id).toBe("568250167242205012");
    expect(typeof event.key_id).toBe("string");
    expect(event.upstream_status).toBe(200);
    expect(JSON.stringify(event)).not.toContain(PUBLIC_KEY_B64);
  });

  it("attributes an auth failure without an actor", async () => {
    const { event } = await oneEvent(() =>
      handleRequest(request("/v1/whoami"), testEnv(), { fetchImpl: createGithubFetch().fetchImpl }),
    );
    expect(event.http_status).toBe(401);
    expect(event.reason).toBe("unauthenticated");
    expect(event.actor_id).toBeNull();
    expect(event.actor_login).toBeNull();
    expect(event.org).toBe(TEST_ORG);
    expect(event.route).toBe("GET /v1/whoami");
    expect(event.upstream_status).toBeNull();
  });

  it("leaves org and actor null on a config failure", async () => {
    const { event } = await oneEvent(() => handleRequest(bearerRequest(), validEnv({ OWNER_USER_ID: undefined })));
    expect(event.http_status).toBe(503);
    expect(event.reason).toBe("config_invalid");
    expect(event.org).toBeNull();
    expect(event.actor_id).toBeNull();
  });

  it("records origin_denied for a foreign Origin", async () => {
    const { event } = await oneEvent(() =>
      handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), testEnv()),
    );
    expect(event.http_status).toBe(403);
    expect(event.reason).toBe("origin_denied");
    expect(event.actor_id).toBeNull();
  });

  it("records preflights, including the denied ones", async () => {
    const ok = await oneEvent(() =>
      handleRequest(
        request("/v1/whoami", {
          method: "OPTIONS",
          headers: { Origin: TEST_ORIGIN, "Access-Control-Request-Method": "GET" },
        }),
        testEnv(),
      ),
    );
    expect(ok.response.status).toBe(204);
    expect(ok.event).toMatchObject({
      route: "OPTIONS /v1/whoami",
      action: "preflight",
      outcome: "ok",
      http_status: 204,
      reason: null,
    });

    const denied = await oneEvent(() =>
      handleRequest(
        request("/v1/whoami", {
          method: "OPTIONS",
          headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" },
        }),
        testEnv(),
      ),
    );
    expect(denied.response.status).toBe(403);
    expect(denied.event.reason).toBe("origin_denied");
  });

  it("records rate_limited together with the 429", async () => {
    const env = testEnv({ RATE_LIMITER: createFakeRateLimiter({ limits: { common: 1 } }).namespace });
    const github = createGithubFetch();
    await handleRequest(request("/v1/whoami"), env, { fetchImpl: github.fetchImpl });
    const { event, response } = await oneEvent(() =>
      handleRequest(request("/v1/whoami"), env, { fetchImpl: github.fetchImpl }),
    );
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).not.toBeNull();
    expect(event.reason).toBe("rate_limited");
    expect(event.http_status).toBe(429);
  });

  it("records read_only for a blocked write with the canonical name", async () => {
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(SECRET_ROUTE, TEST_TOKEN, { method: "PUT" }), testEnv(), {
        fetchImpl: createGithubFetch().fetchImpl,
      }),
    );
    expect(response.status).toBe(403);
    expect(event.reason).toBe("read_only");
    expect(event.resource_name).toBe("NVIDIA_API_KEY_1");
    expect(event.action).toBe("write");
    expect(event.upstream_status).toBeNull();
  });

  it("keeps resource_name null when the name is rejected", async () => {
    const notAllowed = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/variables/UNKNOWN_NAME"), testEnv(), {
        fetchImpl: createGithubFetch().fetchImpl,
      }),
    );
    expect(notAllowed.response.status).toBe(403);
    expect(notAllowed.event.reason).toBe("name_not_allowed");
    expect(notAllowed.event.resource_name).toBeNull();

    const invalid = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/variables/bad-name"), testEnv(), {
        fetchImpl: createGithubFetch().fetchImpl,
      }),
    );
    expect(invalid.response.status).toBe(400);
    expect(invalid.event.reason).toBe("invalid_name");
    expect(invalid.event.resource_name).toBeNull();
  });

  it("hashes the configured policy with numeric sorting and records key_mismatch", async () => {
    const github = createGithubFetch({
      upstream: (url, init) => {
        const path = url.pathname;
        if (path === SECRET_PATH) {
          if (init?.method === "PUT") return new Response(null, { status: 201 });
          return jsonResponse({ visibility: "selected" });
        }
        if (path === `${SECRET_PATH}/repositories`) {
          return jsonResponse({ total_count: 3, repositories: [{ id: 10 }, { id: 2 }, { id: 1 }] });
        }
        if (path === `${SECRETS_PATH}/public-key`) return jsonResponse({ key_id: "222", key: PUBLIC_KEY_B64 });
        return jsonResponse({ message: "not found" }, 404);
      },
    });
    const env = testEnv({
      PROXY_READ_ONLY: "false",
      SECRET_VISIBILITY: "selected",
      SELECTED_REPOSITORY_IDS: "[10,2,1]",
    });

    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest(SECRET_ROUTE, TEST_TOKEN, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: sealedBody("111"),
        }),
        env,
        { fetchImpl: github.fetchImpl },
      ),
    );

    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ error: "key_mismatch", key_id: "222" });
    expect(event.reason).toBe("key_mismatch");
    expect(event.key_id).toBe("222");
    expect(typeof event.key_id).toBe("string");
    expect(event.upstream_status).toBe(200);
    expect(event.policy_hash).toBe(sha256Hex("selected\n1,2,10"));
  });

  it("records the real upstream PUT status (201) while the client gets 204", async () => {
    const github = createGithubFetch({
      upstream: (url, init) => {
        const path = url.pathname;
        if (path === SECRET_PATH) {
          if (init?.method === "PUT") return new Response(null, { status: 201 });
          return jsonResponse({ visibility: "all" });
        }
        if (path === `${SECRETS_PATH}/public-key`) return jsonResponse({ key_id: "111", key: PUBLIC_KEY_B64 });
        return jsonResponse({ message: "not found" }, 404);
      },
    });

    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest(SECRET_ROUTE, TEST_TOKEN, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: sealedBody("111"),
        }),
        testEnv({ PROXY_READ_ONLY: "false" }),
        { fetchImpl: github.fetchImpl },
      ),
    );

    expect(response.status).toBe(204);
    expect(event.http_status).toBe(204);
    expect(event.outcome).toBe("ok");
    expect(event.upstream_status).toBe(201);
    expect(event.key_id).toBe("111");
    expect(event.policy_hash).toBe(sha256Hex("all\n"));
    expect(JSON.stringify(event)).not.toContain(CIPHERTEXT_B64);
  });

  it("records resource_existed=true for the DELETE race (502), never a fake 204", async () => {
    const github = createGithubFetch({
      upstream: (url, init) => {
        if (url.pathname !== SECRET_PATH) return jsonResponse({ message: "not found" }, 404);
        if (init?.method === "DELETE") return jsonResponse({ message: "Not Found" }, 404);
        return jsonResponse({ name: "NVIDIA_API_KEY_1" });
      },
    });

    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(SECRET_ROUTE, TEST_TOKEN, { method: "DELETE" }), testEnv({ PROXY_READ_ONLY: "false" }), {
        fetchImpl: github.fetchImpl,
      }),
    );
    expect(response.status).toBe(502);
    expect(event.reason).toBe("upstream_error");
    expect(event.resource_existed).toBe(true);
    expect(event.upstream_status).toBe(404);
  });

  it("records resource_existed=false for an already absent secret", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ message: "Not Found" }, 404),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(SECRET_ROUTE, TEST_TOKEN, { method: "DELETE" }), testEnv({ PROXY_READ_ONLY: "false" }), {
        fetchImpl: github.fetchImpl,
      }),
    );
    expect(response.status).toBe(204);
    expect(event.outcome).toBe("ok");
    expect(event.resource_existed).toBe(false);
    expect(event.upstream_status).toBe(404);
  });

  it("records resource_existed=true when DELETE fails after a 200 pre-GET", async () => {
    for (const [label, onDelete] of [
      ["upstream 500", () => jsonResponse({ message: "boom" }, 500)],
      ["upstream 429", () => jsonResponse({ message: "slow" }, 429, { "Retry-After": "5" })],
      ["network error", () => { throw new Error("network down"); }],
    ] as const) {
      const github = createGithubFetch({
        upstream: (url, init) => {
          if (url.pathname !== SECRET_PATH) return jsonResponse({ message: "not found" }, 404);
          if (init?.method === "DELETE") return onDelete();
          return jsonResponse({ name: "NVIDIA_API_KEY_1" });
        },
      });
      const { event, response } = await oneEvent(() =>
        handleRequest(bearerRequest(SECRET_ROUTE, TEST_TOKEN, { method: "DELETE" }), testEnv({ PROXY_READ_ONLY: "false" }), {
          fetchImpl: github.fetchImpl,
        }),
      );
      const expectedStatus = label === "upstream 429" ? 503 : 502;
      expect(response.status, label).toBe(expectedStatus);
      expect(event.reason, label).toBe(label === "upstream 429" ? "upstream_rate_limited" : "upstream_error");
      expect(event.resource_existed, label).toBe(true);
      expectSchema(event);
    }
  });

  it("records resource_existed=false when DELETE fails after a 404 pre-GET", async () => {
    const github = createGithubFetch({
      upstream: (_url, init) =>
        init?.method === "DELETE" ? jsonResponse({ message: "boom" }, 500) : jsonResponse({ message: "not found" }, 404),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(SECRET_ROUTE, TEST_TOKEN, { method: "DELETE" }), testEnv({ PROXY_READ_ONLY: "false" }), {
        fetchImpl: github.fetchImpl,
      }),
    );
    expect(response.status).toBe(502);
    expect(event.reason).toBe("upstream_error");
    expect(event.resource_existed).toBe(false);
  });

  it("writes a separate token_revoke_failed event without changing the response", async () => {
    const github = createGithubFetch({
      revoke: () => jsonResponse({ message: "boom" }, 500),
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? jsonResponse({
              name: "NVIDIA_API_KEY_1",
              value: "v",
              created_at: "a",
              updated_at: "b",
            })
          : jsonResponse({}, 404),
    });

    let response!: Response;
    const { events } = await runCaptured(async () => {
      response = await handleRequest(bearerRequest("/v1/actions/variables/NVIDIA_API_KEY_1"), testEnv(), {
        fetchImpl: github.fetchImpl,
      });
    });

    expect(response.status).toBe(200);
    expect(events).toHaveLength(2);
    for (const event of events) expectSchema(event);

    const revoke = events.find((event) => event.reason === "token_revoke_failed");
    expect(revoke).toMatchObject({
      outcome: "error",
      resource_type: "none",
      action: "auth",
      upstream_status: 500,
      http_status: 200,
    });
    const main = events.find((event) => event.reason === null);
    expect(main).toMatchObject({ http_status: 200, upstream_status: 200 });
  });

  it("keeps the exact schema and no secrets across a mixed batch", async () => {
    const variableFetch = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? jsonResponse({ name: "NVIDIA_API_KEY_1", value: VARIABLE_VALUE_CANARY, created_at: "a", updated_at: "b" })
          : jsonResponse({ message: UPSTREAM_BODY_CANARY }, 404),
    });
    const publicKeyFetch = createGithubFetch({
      upstream: () => jsonResponse({ key_id: "568250167242205012", key: PUBLIC_KEY_B64 }),
    });

    const capture = captureConsole();
    let requests = 0;
    try {
      const run = async (fn: () => Promise<Response>): Promise<void> => {
        await fn();
        requests += 1;
      };
      await run(() => handleRequest(request("/health"), {}));
      await run(() => handleRequest(bearerRequest(), testEnv(), { fetchImpl: createGithubFetch().fetchImpl }));
      // Lowercase raw name: only the canonical form may be audited.
      await run(() =>
        handleRequest(bearerRequest("/v1/actions/variables/nvidia_api_key_1"), testEnv(), {
          fetchImpl: variableFetch.fetchImpl,
        }),
      );
      await run(() =>
        handleRequest(bearerRequest("/v1/actions/secrets/public-key"), testEnv(), {
          fetchImpl: publicKeyFetch.fetchImpl,
        }),
      );
      await run(() =>
        handleRequest(request("/v1/whoami", { headers: { Origin: "https://evil.example" } }), testEnv()),
      );
      await run(() => handleRequest(bearerRequest("/does/not/exist"), testEnv(), { fetchImpl: createGithubFetch().fetchImpl }));
    } finally {
      capture.restore();
    }

    const events = capture.events();
    expect(events).toHaveLength(requests);
    for (const event of events) expectSchema(event);

    const joined = capture.lines.join("\n");
    expect(joined).not.toContain(TEST_TOKEN);
    expect(joined).not.toContain(TEST_INSTALLATION_TOKEN);
    expect(joined).not.toContain(VARIABLE_VALUE_CANARY);
    expect(joined).not.toContain(UPSTREAM_BODY_CANARY);
    expect(joined).not.toContain(PUBLIC_KEY_B64);
    expect(joined).not.toContain("nvidia_api_key_1");
    expect(joined).not.toContain(String(validEnv().DEPLOYMENT_SALT));
  });
});

// ---------------------------------------------------------------------------
// Upstream error classes (§11.4, §10.3) seen through the audit.
// ---------------------------------------------------------------------------

describe("upstream error classes (§11.4)", () => {
  const cases = [
    { status: 301, expected: 502, reason: "upstream_error" },
    { status: 401, expected: 502, reason: "upstream_error" },
    { status: 403, expected: 502, reason: "upstream_error" },
    { status: 500, expected: 502, reason: "upstream_error" },
    { status: 422, expected: 400, reason: "invalid_request" },
    { status: 429, expected: 503, reason: "upstream_rate_limited" },
  ] as const;

  for (const testCase of cases) {
    it(`maps upstream ${testCase.status} to ${testCase.expected}`, async () => {
      const github = createGithubFetch({
        upstream: () =>
          jsonResponse(
            { message: UPSTREAM_BODY_CANARY },
            testCase.status,
            testCase.status === 429 ? { "Retry-After": "5" } : {},
          ),
      });
      const { event, response } = await oneEvent(() =>
        handleRequest(bearerRequest(VARIABLE_ROUTE), testEnv(), {
          fetchImpl: github.fetchImpl,
        }),
      );
      expect(response.status).toBe(testCase.expected);
      expect(event.reason).toBe(testCase.reason);
      expect(event.upstream_status).toBe(testCase.status);
      expect(JSON.stringify(event)).not.toContain(UPSTREAM_BODY_CANARY);
    });
  }

  it("maps a 403 secondary limit to upstream_rate_limited with the capped Retry-After", async () => {
    const github = createGithubFetch({
      upstream: () => jsonResponse({ message: "slow" }, 403, { "Retry-After": "30" }),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(VARIABLE_ROUTE), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("Retry-After")).toBe("30");
    expect(event.reason).toBe("upstream_rate_limited");
    expect(event.upstream_status).toBe(403);
  });

  it("maps upstream 404 per route: client 404 for a variable, 502 for a list", async () => {
    const github = createGithubFetch({ upstream: () => jsonResponse({ message: "nope" }, 404) });

    const variable = await oneEvent(() =>
      handleRequest(bearerRequest(VARIABLE_ROUTE), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(variable.response.status).toBe(404);
    expect(variable.event.reason).toBe("not_found");
    expect(variable.event.upstream_status).toBe(404);

    const list = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/variables"), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(list.response.status).toBe(502);
    expect(list.event.reason).toBe("upstream_error");
    expect(list.event.upstream_status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// Every remaining §10.3 code carries its documented reason in the event.
// ---------------------------------------------------------------------------

describe("error reasons through the Worker (§10.3, §13.2)", () => {
  it("records not_owner for a foreign user id", async () => {
    const github = createGithubFetch({ user: () => jsonResponse({ id: 999, login: "someone", type: "User" }) });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest(), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(response.status).toBe(401);
    expect(event.reason).toBe("not_owner");
    expect(event.actor_id).toBeNull();
  });

  it("records policy_mismatch with the configured policy hash", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === SECRET_PATH ? jsonResponse({ visibility: "private" }) : jsonResponse({}, 404),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest(SECRET_ROUTE, TEST_TOKEN, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: sealedBody(),
        }),
        testEnv({ PROXY_READ_ONLY: "false" }),
        { fetchImpl: github.fetchImpl },
      ),
    );
    expect(response.status).toBe(409);
    expect(event.reason).toBe("policy_mismatch");
    expect(event.upstream_status).toBe(200);
    expect(event.policy_hash).toBe(sha256Hex("all\n"));
  });

  it("records payload_too_large for a body over 16 KiB", async () => {
    const base = sealedBody();
    const oversized = base + " ".repeat(16 * 1024 + 1 - base.length);
    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest(SECRET_ROUTE, TEST_TOKEN, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: oversized,
        }),
        testEnv({ PROXY_READ_ONLY: "false" }),
        { fetchImpl: createGithubFetch().fetchImpl },
      ),
    );
    expect(response.status).toBe(413);
    expect(event.reason).toBe("payload_too_large");
    expect(event.upstream_status).toBeNull();
  });

  it("records unsupported_media_type for a non-JSON PUT", async () => {
    const { event, response } = await oneEvent(() =>
      handleRequest(
        bearerRequest(SECRET_ROUTE, TEST_TOKEN, {
          method: "PUT",
          headers: { "Content-Type": "text/plain" },
          body: "x",
        }),
        testEnv({ PROXY_READ_ONLY: "false" }),
        { fetchImpl: createGithubFetch().fetchImpl },
      ),
    );
    expect(response.status).toBe(415);
    expect(event.reason).toBe("unsupported_media_type");
  });

  it("records internal_error when the rate limiter throws", async () => {
    const env = testEnv({
      RATE_LIMITER: {
        idFromName: () => "broken",
        get: () => ({
          fetch: async () => {
            throw new Error("SECRET limiter detail");
          },
        }),
      },
    });
    const { event, response } = await oneEvent(() => handleRequest(bearerRequest(), env));
    expect(response.status).toBe(500);
    expect(event.reason).toBe("internal_error");
    expect(JSON.stringify(event)).not.toContain("SECRET limiter detail");
  });
});
