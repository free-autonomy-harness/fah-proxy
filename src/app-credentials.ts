// Module-level App credential cache for the Worker isolate (PROXY_V1 §7.1, §7.2, §11.1).
//
// Before this file, `runAppRoute` created a fresh App JWT provider and
// installation-id provider for every request, so the §7.1 8-minute JWT reuse
// and the §7.2 1-hour installation-id cache never carried over between
// requests (every request fetched /installation and signed a new JWT).
//
// The cache lives at Worker-module level (never persisted, never a token
// cache: installation tokens stay per-request in `createInstallationTokenProvider`).
// It is keyed by App identity AND the current `fetchImpl`, so tests that use a
// distinct mocked fetch never share state; it is invalidated on 401/404 from
// GitHub and on any App-auth/mint error (see index.ts `runAppRoute`).

import {
  createAppJwtProvider,
  createInstallationIdProvider,
  type AppJwtProvider,
  type InstallationIdProvider,
  type Now,
} from "./github-app";
import type { FetchLimits } from "./limited-fetch";

export interface AppCredentialInput {
  appId: string;
  org: string;
  privateKeyPkcs8: Uint8Array;
  fetchImpl: typeof fetch;
  /** Bounded fetch limits (tests inject a short timeout). */
  limits?: FetchLimits;
}

export interface AppCredentials {
  jwtProvider: AppJwtProvider;
  installIdProvider: InstallationIdProvider;
}

interface CacheEntry {
  appId: string;
  org: string;
  privateKeyPkcs8: Uint8Array;
  fetchImpl: typeof fetch;
  limits: FetchLimits;
  jwtProvider: AppJwtProvider;
  installIdProvider: InstallationIdProvider;
}

function sameLimits(a: FetchLimits, b: FetchLimits): boolean {
  return a.timeoutMs === b.timeoutMs && a.maxBytes === b.maxBytes;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Lazily creates the App JWT provider and installation-id provider for one
 * App identity and keeps them across requests of this isolate. Tests can
 * inject their own instance (fake clock / fetch limits) through HandlerDeps.
 */
export class AppCredentialStore {
  private entry: CacheEntry | null = null;
  private readonly now?: Now;
  private readonly limits?: FetchLimits;

  constructor(options: { now?: Now; limits?: FetchLimits } = {}) {
    if (options.now !== undefined) this.now = options.now;
    if (options.limits !== undefined) this.limits = options.limits;
  }

  get(input: AppCredentialInput): AppCredentials {
    const limits = input.limits ?? this.limits ?? {};
    const current = this.entry;
    if (
      current !== null &&
      current.appId === input.appId &&
      current.org === input.org &&
      current.fetchImpl === input.fetchImpl &&
      sameLimits(current.limits, limits) &&
      sameBytes(current.privateKeyPkcs8, input.privateKeyPkcs8)
    ) {
      return { jwtProvider: current.jwtProvider, installIdProvider: current.installIdProvider };
    }
    const jwtProvider = createAppJwtProvider({
      appId: input.appId,
      privateKeyPkcs8: input.privateKeyPkcs8,
      ...(this.now !== undefined ? { now: this.now } : {}),
    });
    const installIdProvider = createInstallationIdProvider({
      org: input.org,
      jwtProvider,
      fetchImpl: input.fetchImpl,
      ...(this.now !== undefined ? { now: this.now } : {}),
      limits,
    });
    this.entry = {
      appId: input.appId,
      org: input.org,
      // Private bytes are compared on each request; never logged or exposed.
      privateKeyPkcs8: input.privateKeyPkcs8.slice(),
      fetchImpl: input.fetchImpl,
      limits,
      jwtProvider,
      installIdProvider,
    };
    return { jwtProvider, installIdProvider };
  }

  /**
   * Invalidates the cached credentials. Called on any App-auth/mint failure
   * (including 401/404 from GitHub) so the next request re-resolves them.
   */
  invalidate(jwtProvider: AppJwtProvider, installIdProvider: InstallationIdProvider): void {
    jwtProvider.clear();
    installIdProvider.clear();
    if (
      this.entry !== null &&
      this.entry.jwtProvider === jwtProvider &&
      this.entry.installIdProvider === installIdProvider
    ) {
      this.entry = null;
    }
  }

  /** Drops whatever is cached (test seam and isolate reset). */
  reset(): void {
    this.entry = null;
  }
}

/**
 * Per-isolate store shared by all requests of this Worker instance. Tests
 * reset it in test/setup.ts and may inject their own through HandlerDeps.
 */
export const appCredentialStore = new AppCredentialStore();

export function resetAppCredentialStore(): void {
  appCredentialStore.reset();
}
