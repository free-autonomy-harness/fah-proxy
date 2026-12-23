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
}

export function createInstallationIdProvider(options: InstallationIdProviderOptions): InstallationIdProvider {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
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
      let response: Response;
      try {
        response = await fetchImpl(`${GITHUB_API}/orgs/${encodeURIComponent(options.org)}/installation`, {
          method: "GET",
          headers: appHeaders(jwt),
          redirect: "manual",
        });
      } catch {
        throw new AppAuthError("upstream_error", null);
      }

      if (response.status !== 200) {
        // §7.2.4: 401/404 invalidate the cached id; the client gets 502.
        if (response.status === 401 || response.status === 404) clear();
        throw new AppAuthError("upstream_error", response.status);
      }

      let body: unknown;
      try {
        body = await response.json();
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
  const jwt = await options.jwtProvider.get();
  const url = `${GITHUB_API}/app/installations/${options.installationId}/access_tokens`;
  const requestBody = JSON.stringify({ permissions: options.permissions });

  // A token that was minted but will never be returned or cached must not
  // stay alive. The revoke is best effort: its failure is reported through
  // onRevokeFailure and never changes the outcome of the mint.
  const revokeBestEffort = async (token: string): Promise<void> => {
    const outcome = await revokeInstallationToken(token, fetchImpl);
    if (outcome.ok) return;
    try {
      options.onRevokeFailure?.(outcome);
    } catch {
      // A failing callback must never change the mint outcome.
    }
  };

  let lastStatus: number | null = null;
  for (let attempt = 0; attempt < MINT_ATTEMPTS; attempt++) {
    let response: Response;
    try {
      response = await fetchImpl(url, {
        method: "POST",
        headers: { ...appHeaders(jwt), "Content-Type": "application/json" },
        body: requestBody,
        redirect: "manual",
      });
    } catch {
      throw new AppAuthError("upstream_error", null);
    }
    lastStatus = response.status;
    if (response.status !== 201) throw new AppAuthError("upstream_error", response.status);

    let body: unknown;
    try {
      body = await response.json();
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
): Promise<RevokeOutcome> {
  try {
    const response = await fetchImpl(`${GITHUB_API}/installation/token`, {
      method: "DELETE",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "User-Agent": "fah-proxy",
      },
      redirect: "manual",
    });
    return { ok: response.status === 204, upstreamStatus: response.status };
  } catch {
    return { ok: false, upstreamStatus: null };
  }
}

/**
 * Per-request installation token holder. Create ONE instance per request and
 * call `dispose()` in `finally`: it revokes every token it minted.
 *
 * Reuse is allowed only inside that request and only while the token has at
 * least 60 seconds left (§7.3); there is deliberately no cross-request cache,
 * KV, DO storage or module-level variable for tokens.
 */
export interface InstallationTokenProvider {
  get(permissions: InstallationPermissions): Promise<string>;
  /** Revokes all minted tokens; idempotent. Returns one outcome per revoke. */
  dispose(): Promise<RevokeOutcome[]>;
}

export interface InstallationTokenProviderOptions {
  installationIdProvider: InstallationIdProvider;
  jwtProvider: AppJwtProvider;
  fetchImpl?: typeof fetch;
  now?: Now;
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
  const tokens = new Map<string, MintedInstallationToken>();
  // One mint per permission set at a time: concurrent get() calls share the
  // promise, so a token can never be overwritten in `tokens` and leaked.
  const inFlight = new Map<string, Promise<MintedInstallationToken>>();

  return {
    async get(permissions: InstallationPermissions): Promise<string> {
      if (!isLeastPrivilegePermissions(permissions)) throw new AppAuthError("internal_error");
      const cacheKey = permissionsCacheKey(permissions);
      const cached = tokens.get(cacheKey);
      if (cached !== undefined && now() + TOKEN_EXPIRY_MARGIN_MS <= cached.expiresAtMs) return cached.token;

      const pending = inFlight.get(cacheKey);
      if (pending !== undefined) return (await pending).token;

      const minting = (async (): Promise<MintedInstallationToken> => {
        const installationId = await options.installationIdProvider.get();
        return mintInstallationToken({
          installationId,
          permissions,
          jwtProvider: options.jwtProvider,
          fetchImpl,
          now,
          onRevokeFailure: options.onRevokeFailure,
        });
      })();
      inFlight.set(cacheKey, minting);
      try {
        const minted = await minting;
        tokens.set(cacheKey, minted);
        return minted.token;
      } finally {
        inFlight.delete(cacheKey);
      }
    },

    async dispose(): Promise<RevokeOutcome[]> {
      const outcomes: RevokeOutcome[] = [];
      for (const [cacheKey, minted] of [...tokens]) {
        // Drop first: dispose stays idempotent even if a revoke call throws
        // in a future implementation.
        tokens.delete(cacheKey);
        const outcome = await revokeInstallationToken(minted.token, fetchImpl);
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
      return outcomes;
    },
  };
}
