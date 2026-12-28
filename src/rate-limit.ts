// Per-IP rate limiting in a Durable Object (PROXY_V1 §12).
//
// The DO stores only fixed-window counters. The IP itself never reaches the
// DO: the Worker keys the object by HMAC-SHA-256(DEPLOYMENT_SALT, ip) using
// crypto.subtle. Missing CF-Connecting-IP uses the literal bucket "unknown".
// X-Forwarded-For is never read.

export const RATE_WINDOW_MS = 60_000;
const WINDOW_KEY = "window";

export interface RateLimits {
  auth: number;
  read: number;
  write: number;
  common: number;
}

export const DEFAULT_RATE_LIMITS: RateLimits = Object.freeze({
  auth: 30,
  read: 60,
  write: 10,
  common: 100,
});

export interface RateLimitEnvVars {
  RATE_LIMIT_AUTH_PER_MIN?: string;
  RATE_LIMIT_READ_PER_MIN?: string;
  RATE_LIMIT_WRITE_PER_MIN?: string;
  RATE_LIMIT_COMMON_PER_MIN?: string;
}

function parseLimit(raw: string | undefined, fallback: number): number | null {
  if (raw === undefined) return fallback;
  if (!/^[1-9][0-9]{0,8}$/.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : null;
}

/** Returns null when an explicitly configured limit is invalid (fail-closed). */
export function parseRateLimits(env: RateLimitEnvVars): RateLimits | null {
  const auth = parseLimit(env.RATE_LIMIT_AUTH_PER_MIN, DEFAULT_RATE_LIMITS.auth);
  const read = parseLimit(env.RATE_LIMIT_READ_PER_MIN, DEFAULT_RATE_LIMITS.read);
  const write = parseLimit(env.RATE_LIMIT_WRITE_PER_MIN, DEFAULT_RATE_LIMITS.write);
  const common = parseLimit(env.RATE_LIMIT_COMMON_PER_MIN, DEFAULT_RATE_LIMITS.common);
  if (auth === null || read === null || write === null || common === null) return null;
  return { auth, read, write, common };
}

export type RateBucket = "auth" | "read" | "write";

export interface RateDecision {
  allowed: boolean;
  retryAfter: number;
}

export interface RateLimitStorage {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put<T = unknown>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean | void>;
  setAlarm?(scheduledTime: number): Promise<void>;
}

interface WindowState {
  windowStart: number;
  common: number;
  auth: number;
  read: number;
  write: number;
}

function windowStart(now: number): number {
  return Math.floor(now / RATE_WINDOW_MS) * RATE_WINDOW_MS;
}

/**
 * Platform-independent counter logic shared by the Durable Object and tests.
 *
 * Two-phase protocol (§12):
 *  1. preAuth(): increments `common` exactly once and checks the `auth`
 *     bucket against already-recorded spends (it does not spend `auth`).
 *  2. settle(bucket): records exactly one class bucket after the auth
 *     outcome is known (auth failed / OPTIONS -> auth, GET -> read,
 *     PUT/DELETE -> write).
 */
export class RateLimiterCore {
  constructor(
    private readonly storage: RateLimitStorage,
    private readonly limits: RateLimits = DEFAULT_RATE_LIMITS,
    private readonly now: () => number = () => Date.now(),
  ) {}

  private async load(start: number): Promise<WindowState> {
    const stored = await this.storage.get<WindowState>(WINDOW_KEY);
    if (
      stored !== undefined &&
      typeof stored === "object" &&
      stored !== null &&
      stored.windowStart === start &&
      Number.isInteger(stored.common) &&
      Number.isInteger(stored.auth) &&
      Number.isInteger(stored.read) &&
      Number.isInteger(stored.write)
    ) {
      return { ...stored };
    }
    return { windowStart: start, common: 0, auth: 0, read: 0, write: 0 };
  }

  private async save(state: WindowState): Promise<void> {
    await this.storage.put(WINDOW_KEY, state);
    // TTL for the counters: the object drops the window once it is over.
    if (this.storage.setAlarm) {
      await this.storage.setAlarm(state.windowStart + RATE_WINDOW_MS + 1_000);
    }
  }

  private retryAfter(start: number): number {
    const remaining = start + RATE_WINDOW_MS - this.now();
    return Math.max(1, Math.ceil(remaining / 1000));
  }

  async preAuth(): Promise<RateDecision> {
    const now = this.now();
    const start = windowStart(now);
    const state = await this.load(start);
    state.common += 1;
    let allowed = state.common <= this.limits.common;
    if (state.auth >= this.limits.auth) allowed = false;
    await this.save(state);
    return { allowed, retryAfter: this.retryAfter(start) };
  }

  async settle(bucket: RateBucket): Promise<RateDecision> {
    const now = this.now();
    const start = windowStart(now);
    const state = await this.load(start);
    state[bucket] += 1;
    const allowed = state[bucket] <= this.limits[bucket];
    await this.save(state);
    return { allowed, retryAfter: this.retryAfter(start) };
  }

  /** Drops the finished window (called from the DO alarm). */
  async expireFinishedWindow(): Promise<void> {
    const stored = await this.storage.get<WindowState>(WINDOW_KEY);
    if (stored !== undefined && stored !== null && stored.windowStart + RATE_WINDOW_MS < this.now()) {
      await this.storage.delete(WINDOW_KEY);
    }
  }
}

// ---------------------------------------------------------------------------
// Worker-side helpers: HMAC of the client IP and DO RPC.
// ---------------------------------------------------------------------------

export interface DurableObjectStubLike {
  fetch(input: string, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface RateLimitWorkerEnv {
  RATE_LIMITER: DurableObjectNamespaceLike;
  DEPLOYMENT_SALT: string;
}

/** hex(HMAC-SHA-256(key = salt, message = ip)) via WebCrypto. */
export async function hmacClientKey(salt: string, ip: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(salt),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(ip)));
  let hex = "";
  for (const byte of digest) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

/**
 * DO name: HMAC of CF-Connecting-IP, or "unknown" when the header is absent
 * (non-Cloudflare environment). X-Forwarded-For is ignored on purpose.
 */
export async function rateLimitKey(salt: string, request: Request): Promise<string> {
  const ip = request.headers.get("cf-connecting-ip");
  if (ip === null) return "unknown";
  return `ip:${await hmacClientKey(salt, ip)}`;
}

async function callLimiter(
  env: RateLimitWorkerEnv,
  key: string,
  payload: { op: "pre-auth" } | { op: "settle"; bucket: RateBucket },
): Promise<RateDecision> {
  const id = env.RATE_LIMITER.idFromName(key);
  const stub = env.RATE_LIMITER.get(id);
  const response = await stub.fetch("https://rate-limiter.internal/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw new Error("rate limiter unavailable");
  const decision = (await response.json()) as Partial<RateDecision> | null;
  // Fail closed on a malformed DO answer: a non-finite, fractional or
  // non-positive retryAfter would otherwise be echoed as a bogus
  // `Retry-After` header on a 429 (§10.3, §12).
  if (
    decision === null ||
    typeof decision !== "object" ||
    typeof decision.allowed !== "boolean" ||
    typeof decision.retryAfter !== "number" ||
    !Number.isSafeInteger(decision.retryAfter) ||
    decision.retryAfter < 1
  ) {
    throw new Error("rate limiter returned an invalid decision");
  }
  return { allowed: decision.allowed, retryAfter: decision.retryAfter };
}

export async function preAuthRateLimit(env: RateLimitWorkerEnv, request: Request): Promise<RateDecision> {
  return callLimiter(env, await rateLimitKey(env.DEPLOYMENT_SALT, request), { op: "pre-auth" });
}

export async function settleRateLimit(
  env: RateLimitWorkerEnv,
  request: Request,
  bucket: RateBucket,
): Promise<RateDecision> {
  return callLimiter(env, await rateLimitKey(env.DEPLOYMENT_SALT, request), { op: "settle", bucket });
}

// ---------------------------------------------------------------------------
// The Durable Object itself.
// ---------------------------------------------------------------------------

export interface DurableObjectStorageLike extends RateLimitStorage {}

export interface DurableObjectStateLike {
  storage: DurableObjectStorageLike;
}

/**
 * RateLimiter Durable Object. Uses the classic (non-extending) Durable Object
 * shape so the class stays importable and testable outside workerd.
 */
export class RateLimiter {
  private readonly core: RateLimiterCore;

  constructor(
    private readonly state: DurableObjectStateLike,
    env: RateLimitEnvVars,
  ) {
    this.core = new RateLimiterCore(
      state.storage,
      parseRateLimits(env) ?? DEFAULT_RATE_LIMITS,
      () => Date.now(),
    );
  }

  async fetch(request: Request): Promise<Response> {
    let body: { op?: unknown; bucket?: unknown };
    try {
      body = (await request.json()) as { op?: unknown; bucket?: unknown };
    } catch {
      return new Response("bad request", { status: 400 });
    }
    if (body !== null && typeof body === "object" && body.op === "pre-auth") {
      return Response.json(await this.core.preAuth());
    }
    if (
      body !== null &&
      typeof body === "object" &&
      body.op === "settle" &&
      (body.bucket === "auth" || body.bucket === "read" || body.bucket === "write")
    ) {
      return Response.json(await this.core.settle(body.bucket));
    }
    return new Response("bad request", { status: 400 });
  }

  async alarm(): Promise<void> {
    await this.core.expireFinishedWindow();
  }
}
