// GitHub App authentication for fah-proxy (PROXY_V1 §7).
//
// Owns the App-side credential flow:
//   1. RS256 App JWT (§7.1): header {alg,typ}, claims {iss,iat,exp} only -
//      no `aud`, lifetime exactly 10 minutes, reused for at most 8 minutes.
//   2. Server-side installation id (§7.2): GET /orgs/{org}/installation with
//      the App JWT, account-checked against GITHUB_ORG, cached at most 1 hour.
//   3. Installation token (§7.3): minted right before the upstream call with
//      downscoped permissions (§7.4), no TTL parameter, kept in memory only,
//      reused inside one request while it has at least 60s left, and revoked in
//      `dispose()` (call from `finally`).
//
// Nothing here logs or returns a JWT, private key or token outside the
// in-memory request scope (§13.1). Errors carry only a reason and an upstream
// status - never a response body, header or token fragment.

import { GITHUB_API } from "./auth";
import {
  LimitedFetchError,
  fetchLimited,
  parseJsonBody,
  type FetchLimits,
  type LimitedFetchResponse,
} from "./limited-fetch";
import {
  isLeastPrivilegePermissions,
  type InstallationPermissions,
} from "./permissions";

/** Milliseconds clock; injectable for tests. */
export type Now = () => number;

const JWT_IAT_SKEW_SECONDS = 60;
const JWT_LIFETIME_SECONDS = 600; // exp - iat <= 600 (§7.1)
const JWT_REUSE_MS = 8 * 60 * 1000; // in-memory reuse cap (§7.1)
const INSTALLATION_CACHE_MS = 60 * 60 * 1000; // <= 1 hour (§7.2)
const TOKEN_EXPIRY_MARGIN_MS = 60 * 1000; // expires_at - now must be >= 60s (§7.3)
const MINT_ATTEMPTS = 2; // one retry for a nearly expired token (§7.3)

export type AppAuthReason = "config_invalid" | "upstream_error" | "internal_error";

/**
 * Generic App-auth failure. `message` is the reason enum only: never an
 * upstream body, a token, a JWT or key material.
 */
export class AppAuthError extends Error {
  readonly reason: AppAuthReason;
  readonly upstreamStatus: number | null;

  constructor(reason: AppAuthReason, upstreamStatus: number | null = null) {
    super(reason);
    this.name = "AppAuthError";
    this.reason = reason;
    this.upstreamStatus = upstreamStatus;
  }
}

// ---------------------------------------------------------------------------
// Encoding helpers.
// ---------------------------------------------------------------------------

function base64UrlFromBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlFromJson(value: unknown): string {
  return base64UrlFromBytes(new TextEncoder().encode(JSON.stringify(value)));
}

function appHeaders(jwt: string): Record<string, string> {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${jwt}`,
    "User-Agent": "fah-proxy",
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// App JWT (§7.1).
// ---------------------------------------------------------------------------

export interface AppJwtProvider {
  /** A valid App JWT; reuses the previous one for at most 8 minutes. */
  get(): Promise<string>;
  /** Drops the cached JWT so the next get() signs a fresh one (on 401/404). */
  clear(): void;
}

export interface AppJwtProviderOptions {
  appId: string;
  /** PKCS#8 DER (PKCS#1 input is wrapped by config.ts). Never logged. */
  privateKeyPkcs8: Uint8Array;
  now?: Now;
}

export function createAppJwtProvider(options: AppJwtProviderOptions): AppJwtProvider {
  const now = options.now ?? (() => Date.now());
  type ImportedKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
  let importedKey: ImportedKey | null = null;
  let cachedJwt: string | null = null;
  let cachedUntilMs = 0;

  const importKey = async (): Promise<ImportedKey> => {
    if (importedKey !== null) return importedKey;
    try {
      importedKey = await crypto.subtle.importKey(
        "pkcs8",
        options.privateKeyPkcs8,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["sign"],
      );
    } catch {
      // Never surface the key or the underlying error (§13.1).
      throw new AppAuthError("config_invalid");
    }
    return importedKey;
  };

  return {
    clear(): void {
      cachedJwt = null;
      cachedUntilMs = 0;
    },
    async get(): Promise<string> {
      const nowMs = now();
      if (cachedJwt !== null && nowMs < cachedUntilMs) return cachedJwt;

      const iat = Math.floor(nowMs / 1000) - JWT_IAT_SKEW_SECONDS;
      const exp = iat + JWT_LIFETIME_SECONDS;
      // No `aud` claim, ever (§7.1). Field order is fixed for deterministic tests.
      const header = { alg: "RS256", typ: "JWT" };
      const claims = { iss: String(options.appId), iat, exp };
      const signingInput = `${base64UrlFromJson(header)}.${base64UrlFromJson(claims)}`;

      let signature: ArrayBuffer;
      try {
        signature = await crypto.subtle.sign(
          "RSASSA-PKCS1-v1_5",
          await importKey(),
          new TextEncoder().encode(signingInput),
        );
      } catch (error) {
        if (error instanceof AppAuthError) throw error;
        throw new AppAuthError("internal_error");
      }

      cachedJwt = `${signingInput}.${base64UrlFromBytes(new Uint8Array(signature))}`;
      cachedUntilMs = nowMs + JWT_REUSE_MS;
      return cachedJwt;
    },
  };
}

// ---------------------------------------------------------------------------
// Installation id (§7.2): server-side only, never from the client.
// ---------------------------------------------------------------------------

export interface InstallationIdProvider {
  get(): Promise<number>;
  /** Drops the cached id (also done automatically on 401/404). */
  clear(): void;
}

export interface InstallationIdProviderOptions {
  org: string;
  jwtProvider: AppJwtProvider;
  fetchImpl?: typeof fetch;
  now?: Now;
  /** Test seam for the bounded GitHub fetch (§11.3). */
  limits?: FetchLimits;
}

export function createInstallationIdProvider(options: InstallationIdProviderOptions): InstallationIdProvider {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const limits = options.limits ?? {};
  let cached: { id: number; untilMs: number } | null = null;

  const clear = (): void => {
    cached = null;
  };

  return {
    clear,
    async get(): Promise<number> {
      const nowMs = now();
      if (cached !== null && nowMs < cached.untilMs) return cached.id;

      const jwt = await options.jwtProvider.get();
      let response: LimitedFetchResponse;
      try {
        response = await fetchLimited(
          fetchImpl,
          `${GITHUB_API}/orgs/${encodeURIComponent(options.org)}/installation`,
          { method: "GET", headers: appHeaders(jwt) },
          { ...limits, keepBody: (status) => status === 200 },
        );
      } catch (error) {
        // Network failure, timeout or oversized body before/after headers.
        const status = error instanceof LimitedFetchError ? error.responseStatus : null;
        throw new AppAuthError("upstream_error", status);
      }

      if (response.status !== 200) {
        // §7.2.4: 401/404 invalidate the cached id; the client gets 502.
        if (response.status === 401 || response.status === 404) {
          clear();
          if (response.status === 401) options.jwtProvider.clear();
        }
        throw new AppAuthError("upstream_error", response.status);
      }

      let body: unknown;
      try {
        body = parseJsonBody(response.body);
      } catch {
        throw new AppAuthError("upstream_error", response.status);
      }
      const installationId = parseInstallation(body, options.org);
      cached = { id: installationId, untilMs: nowMs + INSTALLATION_CACHE_MS };
      return installationId;
    },
  };
}

function parseInstallation(body: unknown, org: string): number {
  const fail = (): never => {
    throw new AppAuthError("upstream_error", 200);
  };
  if (!isRecord(body)) return fail();
  const account = body.account;
  if (!isRecord(account)) return fail();
  if (account.type !== "Organization") return fail();
  if (typeof account.login !== "string" || account.login.toLowerCase() !== org.toLowerCase()) return fail();
  if (typeof account.id !== "number" || !Number.isSafeInteger(account.id)) return fail();
  const id = body.id;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) return fail();
  return id;
}

// ---------------------------------------------------------------------------
// Installation token (§7.3) with downscope (§7.4).
// ---------------------------------------------------------------------------

export interface MintedInstallationToken {
  token: string;
  expiresAtMs: number;
}

export interface MintInstallationTokenOptions {
  installationId: number;
  permissions: InstallationPermissions;
  jwtProvider: AppJwtProvider;
  fetchImpl?: typeof fetch;
  now?: Now;
  /** Test seam for the bounded GitHub fetch (§11.3). */
  limits?: FetchLimits;
  /**
   * Called once per failed best-effort revoke of a token that will never be
   * returned. The caller writes the separate §13.2 audit event; the mint's own
   * error is never changed by it (§7.3).
   */
  onRevokeFailure?: (outcome: RevokeOutcome) => void;
}

/**
 * Mints one installation token with exactly `permissions`. `expires_at` is
 * never sent: GitHub fixes the TTL at ~1 hour and only returns it (§7.3).
 * A token that already expires within a minute is retried once.
 */
export async function mintInstallationToken(options: MintInstallationTokenOptions): Promise<MintedInstallationToken> {
  // Defense in depth: the provider already validates the id it got from
  // parseInstallation, but this exported helper must not build a URL from an
  // arbitrary number.
  if (!Number.isSafeInteger(options.installationId) || options.installationId <= 0) {
    throw new AppAuthError("internal_error");
  }
  if (!isLeastPrivilegePermissions(options.permissions)) throw new AppAuthError("internal_error");
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const limits = options.limits ?? {};
  const jwt = await options.jwtProvider.get();
  const url = `${GITHUB_API}/app/installations/${options.installationId}/access_tokens`;
  const requestBody = JSON.stringify({ permissions: options.permissions });

  // A token that was minted but will never be returned or cached must not
  // stay alive. The revoke is best effort: its failure is reported through
  // onRevokeFailure and never changes the outcome of the mint.
  const revokeBestEffort = async (token: string): Promise<void> => {
    const outcome = await revokeInstallationToken(token, fetchImpl, limits);
    if (outcome.ok) return;
    try {
      options.onRevokeFailure?.(outcome);
    } catch {
      // A failing callback must never change the mint outcome.
    }
  };

  let lastStatus: number | null = null;
  for (let attempt = 0; attempt < MINT_ATTEMPTS; attempt++) {
    let response: LimitedFetchResponse;
    try {
      response = await fetchLimited(
        fetchImpl,
        url,
        {
          method: "POST",
          headers: { ...appHeaders(jwt), "Content-Type": "application/json" },
          body: requestBody,
        },
        { ...limits, keepBody: (status) => status === 201 },
      );
    } catch (error) {
      const status = error instanceof LimitedFetchError ? error.responseStatus : null;
      throw new AppAuthError("upstream_error", status);
    }
    lastStatus = response.status;
    if (response.status !== 201) {
      // 401 rejects the JWT itself; 404 means the cached installation id is
      // gone. Both invalidate the module-level credential cache.
      if (response.status === 401 || response.status === 404) options.jwtProvider.clear();
      throw new AppAuthError("upstream_error", response.status);
    }

    let body: unknown;
    try {
      body = parseJsonBody(response.body);
    } catch {
      throw new AppAuthError("upstream_error", response.status);
    }
    if (!isRecord(body) || typeof body.token !== "string" || body.token.length === 0) {
      throw new AppAuthError("upstream_error", response.status);
    }
    const token = body.token;
    const expiresAtMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : Number.NaN;
    if (!Number.isFinite(expiresAtMs)) {
      // The token was read but is unusable: revoke it before failing.
      await revokeBestEffort(token);
      throw new AppAuthError("upstream_error", response.status);
    }
    if (expiresAtMs >= now() + TOKEN_EXPIRY_MARGIN_MS) {
      return { token, expiresAtMs };
    }
    // Too close to expiry: treat as an error and try once more (§7.3). The
    // unusable token is revoked best-effort first - it was minted but will
    // never be cached or returned, so it must not stay alive.
    await revokeBestEffort(token);
  }
  // Both mint responses were 201 but unusably short-lived, so the reported
  // upstream status is 201 (the mint succeeded; only the token was unusable).
  throw new AppAuthError("upstream_error", lastStatus);
}

export interface RevokeOutcome {
  ok: boolean;
  /** DELETE /installation/token status; null on a network error. */
  upstreamStatus: number | null;
}

/**
 * Best-effort revoke: `DELETE /installation/token` with the installation
 * token, expecting 204. One call, no retry loop (§7.3). Never throws and never
 * exposes the token; a failure is reported through the outcome.
 */
export async function revokeInstallationToken(
  token: string,
  fetchImpl: typeof fetch = fetch,
  limits: FetchLimits = {},
): Promise<RevokeOutcome> {
  try {
    const response = await fetchLimited(
      fetchImpl,
      `${GITHUB_API}/installation/token`,
      {
        method: "DELETE",
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "User-Agent": "fah-proxy",
        },
      },
      { ...limits, keepBody: () => false },
    );
    return { ok: response.status === 204, upstreamStatus: response.status };
  } catch {
    return { ok: false, upstreamStatus: null };
  }
}

/**
 * Per-request installation token holder. Create ONE instance per request and
 * call `dispose()` in `finally`: it revokes every token it minted.
 *
 * Lifecycle contract:
 * - `dispose()` closes the holder. It first waits for every in-flight mint to
 *   settle (success or failure), so a token can never be stored after the
 *   revoke pass, then revokes every minted token exactly once. It is
 *   idempotent: a later call does not revoke again and resolves after the
 *   first call finished, with an empty outcome list.
 * - `get()` after `dispose()` has started rejects with
 *   `AppAuthError("internal_error")` and never mints a new token. A `get()`
 *   that was already in flight rejects the same way instead of handing out a
 *   token that `dispose()` is about to revoke (that token is still revoked).
 *
 * Reuse is allowed only inside that request and only while the token has at
 * least 60 seconds left (§7.3); there is deliberately no cross-request cache,
 * KV, DO storage or module-level variable for tokens.
 */
export interface InstallationTokenProvider {
  get(permissions: InstallationPermissions): Promise<string>;
  /**
   * Waits for in-flight mints, revokes all minted tokens and closes the
   * holder; idempotent. Returns one outcome per revoke of this call.
   */
  dispose(): Promise<RevokeOutcome[]>;
}

export interface InstallationTokenProviderOptions {
  installationIdProvider: InstallationIdProvider;
  jwtProvider: AppJwtProvider;
  fetchImpl?: typeof fetch;
  now?: Now;
  /** Test seam for the bounded GitHub fetch (§11.3). */
  limits?: FetchLimits;
  /**
   * Called once per failed revoke. The caller writes the separate §13.2 audit
   * event (reason `token_revoke_failed`, upstream_status from the outcome);
   * the request's own response is never changed by it (§7.3).
   */
  onRevokeFailure?: (outcome: RevokeOutcome) => void;
}

function permissionsCacheKey(permissions: InstallationPermissions): string {
  const record = permissions as unknown as Record<string, string | undefined>;
  return Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
    .map((key) => `${key}=${record[key]}`)
    .join(";");
}

export function createInstallationTokenProvider(
  options: InstallationTokenProviderOptions,
): InstallationTokenProvider {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const limits = options.limits ?? {};
  const tokens = new Map<string, MintedInstallationToken>();
  // One mint per permission set at a time: concurrent get() calls share the
  // promise, so a token can never be overwritten in `tokens` and leaked.
  const inFlight = new Map<string, Promise<MintedInstallationToken>>();
  // Lifecycle: once dispose() starts, `disposed` closes get() and no new mint
  // can begin. The dispose run waits for every in-flight mint before it drains
  // `tokens`, so no token can land in the map after the drain.
  let disposed = false;
  let disposeRun: Promise<RevokeOutcome[]> | null = null;

  const closedError = (): AppAuthError => new AppAuthError("internal_error");

  const revokeAll = async (): Promise<RevokeOutcome[]> => {
    const outcomes: RevokeOutcome[] = [];
    // Drain until both the in-flight mints and the token cache are empty. A
    // mint that settles during dispose stores its token before its `finally`
    // clears `inFlight`, so re-checking after every settle cannot miss it.
    for (;;) {
      const pending = [...inFlight.values()];
      if (pending.length > 0) {
        // Never reject: a failed mint is reported to its get() caller only.
        await Promise.allSettled(pending);
        continue;
      }
      if (tokens.size === 0) return outcomes;
      for (const [cacheKey, minted] of [...tokens]) {
        // Drop first: exactly one revoke per token, even across repeated
        // dispose() calls or a throwing callback.
        tokens.delete(cacheKey);
        const outcome = await revokeInstallationToken(minted.token, fetchImpl, limits);
        outcomes.push(outcome);
        if (!outcome.ok) {
          try {
            options.onRevokeFailure?.(outcome);
          } catch {
            // A failing callback must never change the request outcome
            // (dispose runs in `finally`); the revoke failure is already
            // reported in `outcomes`.
          }
        }
      }
    }
  };

  return {
    async get(permissions: InstallationPermissions): Promise<string> {
      if (disposed) throw closedError();
      if (!isLeastPrivilegePermissions(permissions)) throw new AppAuthError("internal_error");
      const cacheKey = permissionsCacheKey(permissions);
      const cached = tokens.get(cacheKey);
      if (cached !== undefined && now() + TOKEN_EXPIRY_MARGIN_MS <= cached.expiresAtMs) return cached.token;

      const pending = inFlight.get(cacheKey);
      if (pending !== undefined) {
        const minted = await pending;
        // dispose() may have started while waiting: never hand out a token
        // that it is about to revoke.
        if (disposed) throw closedError();
        return minted.token;
      }

      const minting = (async (): Promise<MintedInstallationToken> => {
        const installationId = await options.installationIdProvider.get();
        try {
          return await mintInstallationToken({
            installationId,
            permissions,
            jwtProvider: options.jwtProvider,
            fetchImpl,
            now,
            limits,
            onRevokeFailure: options.onRevokeFailure,
          });
        } catch (error) {
          // A 401 rejects the JWT and a 404 means the installation id is gone;
          // both are cleared so the next request re-resolves from GitHub.
          if (error instanceof AppAuthError && (error.upstreamStatus === 401 || error.upstreamStatus === 404)) {
            if (error.upstreamStatus === 401) options.jwtProvider.clear();
            options.installationIdProvider.clear();
          }
          throw error;
        }
      })();
      inFlight.set(cacheKey, minting);
      try {
        const minted = await minting;
        // Store before the disposed check: dispose() must still see and revoke
        // a token that will not be handed out.
        tokens.set(cacheKey, minted);
        if (disposed) throw closedError();
        return minted.token;
      } finally {
        inFlight.delete(cacheKey);
      }
    },

    dispose(): Promise<RevokeOutcome[]> {
      if (disposeRun !== null) {
        // A concurrent or repeated call: wait for the first run, revoke nothing
        // more and keep the historical empty outcome list.
        return disposeRun.then(() => []);
      }
      disposed = true;
      disposeRun = revokeAll();
      return disposeRun;
    },
  };
}
