// Shared test helpers: a valid env, a fake Durable Object namespace running
// the real counter logic, and a scripted GitHub API fetch.

import { generateKeyPairSync } from "node:crypto";
import { parseConfig, type Config, type Env } from "../src/config";
import {
  DEFAULT_RATE_LIMITS,
  RateLimiterCore,
  type DurableObjectNamespaceLike,
  type RateLimitStorage,
  type RateLimits,
} from "../src/rate-limit";

function rsaPem(format: "pkcs8" | "pkcs1"): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return format === "pkcs8"
    ? String(privateKey.export({ type: "pkcs8", format: "pem" }))
    : String(privateKey.export({ type: "pkcs1", format: "pem" }));
}

// Generated once per test run; committed key material is never used.
export const TEST_PKCS8_PEM = rsaPem("pkcs8");
export const TEST_PKCS1_PEM = rsaPem("pkcs1");

export const TEST_OWNER_ID = 1234567;
export const TEST_OWNER_LOGIN = "owner-login";
export const TEST_ORG = "free-autonomy-harness";
export const TEST_ORIGIN = "https://console.example.com";
// Deliberately not shaped like a real credential: no provider prefix.
export const TEST_TOKEN = "test-bearer-token-0123456789";
export const TEST_INSTALLATION_ID = 424242;
export const TEST_INSTALLATION_TOKEN = "test-installation-token-0123456789";

/**
 * Token with an installation/refresh prefix, assembled at runtime so no
 * real-looking credential literal is committed.
 */
export function prefixedToken(kind: "installation" | "refresh", suffix = "notARealCredential"): string {
  const prefix = kind === "installation" ? "gh" + "s" : "gh" + "r";
  return `${prefix}_${suffix}`;
}

export function validEnv(overrides: Partial<Env> = {}): Env {
  return {
    GITHUB_ORG: TEST_ORG,
    OWNER_USER_ID: String(TEST_OWNER_ID),
    ALLOWED_ORIGIN: TEST_ORIGIN,
    GITHUB_APP_ID: "123456",
    GITHUB_APP_PRIVATE_KEY: TEST_PKCS8_PEM,
    DEPLOYMENT_SALT: "0123456789abcdef0123456789abcdef",
    ALLOWED_SECRET_NAMES: '["NVIDIA_API_KEY_1"]',
    SECRET_VISIBILITY: "all",
    PROXY_READ_ONLY: "true",
    RATE_LIMITER: createFakeRateLimiter().namespace,
    ...overrides,
  };
}

export function validConfig(overrides: Partial<Env> = {}): Config {
  const parsed = parseConfig(validEnv(overrides));
  if (!parsed.ok) throw new Error(`test env is invalid: ${parsed.field}`);
  return parsed.config;
}

// ---------------------------------------------------------------------------
// Fake Durable Object namespace (runs the real RateLimiterCore).
// ---------------------------------------------------------------------------

function mapStorage(map: Map<string, unknown>): RateLimitStorage {
  return {
    async get<T>(key: string): Promise<T | undefined> {
      return map.get(key) as T | undefined;
    },
    async put<T>(key: string, value: T): Promise<void> {
      map.set(key, value);
    },
    async delete(key: string): Promise<boolean> {
      return map.delete(key);
    },
    async setAlarm(): Promise<void> {
      // No alarm support needed in unit tests.
    },
  };
}

export interface FakeRateLimiter {
  namespace: DurableObjectNamespaceLike;
  /** DO names in call order (HMAC hex or "unknown"). */
  names: string[];
  /** Ops in call order. */
  ops: Array<{ name: string; op: string; bucket?: string }>;
  storageFor(name: string): Map<string, unknown>;
}

export function createFakeRateLimiter(
  options: { now?: () => number; limits?: Partial<RateLimits> } = {},
): FakeRateLimiter {
  const now = options.now ?? (() => Date.now());
  const limits: RateLimits = { ...DEFAULT_RATE_LIMITS, ...options.limits };
  const storages = new Map<string, Map<string, unknown>>();
  const cores = new Map<string, RateLimiterCore>();
  const names: string[] = [];
  const ops: FakeRateLimiter["ops"] = [];

  const storageFor = (name: string): Map<string, unknown> => {
    let storage = storages.get(name);
    if (storage === undefined) {
      storage = new Map();
      storages.set(name, storage);
    }
    return storage;
  };

  const namespace: DurableObjectNamespaceLike = {
    idFromName(name: string): unknown {
      names.push(name);
      return name;
    },
    get(id: unknown) {
      const name = String(id);
      let core = cores.get(name);
      if (core === undefined) {
        core = new RateLimiterCore(mapStorage(storageFor(name)), limits, now);
        cores.set(name, core);
      }
      return {
        async fetch(_input: string, init?: RequestInit): Promise<Response> {
          const body = JSON.parse(String(init?.body ?? "{}")) as { op: string; bucket?: "auth" | "read" | "write" };
          ops.push({ name, op: body.op, ...(body.bucket ? { bucket: body.bucket } : {}) });
          const decision = body.op === "pre-auth" ? await core.preAuth() : await core.settle(body.bucket ?? "auth");
          return Response.json(decision);
        },
      };
    },
  };

  return { namespace, names, ops, storageFor };
}

// ---------------------------------------------------------------------------
// Scripted GitHub API.
// ---------------------------------------------------------------------------

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });
}

export interface GithubScript {
  user?: () => Response | Promise<Response>;
  members?: () => Response | Promise<Response>;
  membership?: () => Response | Promise<Response>;
  installation?: () => Response | Promise<Response>;
  mint?: () => Response | Promise<Response>;
  revoke?: () => Response | Promise<Response>;
  /** Everything after auth/App endpoints (the Actions API itself). */
  upstream?: (url: URL, init?: RequestInit) => Response | Promise<Response>;
}

export interface GithubFetch {
  fetchImpl: typeof fetch;
  calls: Array<{ url: string; init?: RequestInit }>;
}

export function createGithubFetch(script: GithubScript = {}): GithubFetch {
  const calls: GithubFetch["calls"] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    calls.push({ url: request.url, ...(init ? { init } : {}) });
    const path = new URL(request.url).pathname;
    if (path === "/user") {
      return script.user
        ? script.user()
        : jsonResponse({ id: TEST_OWNER_ID, login: TEST_OWNER_LOGIN, type: "User" });
    }
    if (/^\/orgs\/[^/]+\/members\/[^/]+$/.test(path)) {
      return script.members ? script.members() : new Response(null, { status: 204 });
    }
    if (/^\/orgs\/[^/]+\/memberships\/[^/]+$/.test(path)) {
      return script.membership ? script.membership() : jsonResponse({ state: "active", role: "admin" });
    }
    if (path === `/orgs/${TEST_ORG}/installation`) {
      return script.installation
        ? script.installation()
        : jsonResponse({ id: TEST_INSTALLATION_ID, account: { login: TEST_ORG, type: "Organization", id: 1 } });
    }
    if (request.method === "POST" && path === `/app/installations/${TEST_INSTALLATION_ID}/access_tokens`) {
      return script.mint
        ? script.mint()
        : jsonResponse(
            { token: TEST_INSTALLATION_TOKEN, expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString() },
            201,
          );
    }
    if (request.method === "DELETE" && path === "/installation/token") {
      return script.revoke ? script.revoke() : new Response(null, { status: 204 });
    }
    if (script.upstream) return script.upstream(new URL(request.url), init);
    return jsonResponse({ message: "not found" }, 404);
  }) as typeof fetch;
  return { fetchImpl, calls };
}

export function request(path = "/v1/whoami", init: RequestInit = {}): Request {
  return new Request(`https://proxy.example${path}`, init);
}

export function bearerRequest(path = "/v1/whoami", token = TEST_TOKEN, init: RequestInit = {}): Request {
  const headers = new Headers(init.headers ?? {});
  headers.set("Authorization", `Bearer ${token}`);
  return request(path, { ...init, headers });
}
