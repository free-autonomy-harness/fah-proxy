// Sealed-box payload validation and the public-key cache (PROXY_V1 §9.2-§9.4).
//
// The Worker never decrypts: it only checks that the browser sent a
// well-formed libsodium `crypto_box_seal` ciphertext (strict standard base64,
// plausible length) together with a syntactically valid `key_id`, and that the
// key_id still matches the key GitHub serves right now.
//
// Error paths return null / {ok:false}: the HTTP layer maps them to the
// generic codes of §10.3. No ciphertext, key material or upstream body ever
// appears in an error, a log line or an audit field.

export const SEALED_BOX_OVERHEAD_BYTES = 48; // ephemeral pk (32) + MAC (16)
export const SEALED_BOX_MAX_PLAINTEXT_BYTES = 4096;
export const PUBLIC_KEY_BYTES = 32;
/** Hard ceiling for the in-memory key cache (§9.3, §4.2). */
export const PUBLIC_KEY_CACHE_MAX_SECONDS = 120;
/** Nested objects deeper than this are rejected by the duplicate scanner (§9.4). */
export const SEALED_JSON_MAX_DEPTH = 2;

/** Upstream `key_id` format (§9.2, §11.4): a numeric string. */
const UPSTREAM_KEY_ID_RE = /^[0-9]{1,64}$/;
/** Client `key_id` syntax (§9.4): alphanumerics, compared to the fresh upstream id. */
const CLIENT_KEY_ID_RE = /^[A-Za-z0-9]{1,64}$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Strict standard-base64 (§9.4 steps 1-4): alphabet, mandatory padding,
 * decodability and canonical round-trip. URL-safe input is rejected.
 */
export function strictBase64Bytes(value: unknown): Uint8Array | null {
  if (typeof value !== "string" || value.length === 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/u.test(value)) return null;
  if (value.length % 4 !== 0) return null;
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    return null;
  }
  if (btoa(binary) !== value) return null;
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// ---------------------------------------------------------------------------
// Duplicate-key / depth scanner (§9.4).
// ---------------------------------------------------------------------------

/**
 * Linear pass over raw JSON text (string- and escape-aware). Returns true when
 * an object repeats a key at the same nesting level or nesting exceeds
 * `maxDepth`. `JSON.parse` silently keeps the last duplicate, so this runs on
 * the text before parsing. Malformed text is also reported as a problem;
 * JSON.parse rejects it afterwards anyway.
 */
export function hasDuplicateKeysOrExcessDepth(text: string, maxDepth = SEALED_JSON_MAX_DEPTH): boolean {
  // One entry per open container: a Set for objects (seen keys), null for arrays.
  const levels: Array<Set<string> | null> = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < text.length) {
        const c = text[i];
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === '"') break;
        i += 1;
      }
      if (i >= text.length) return true; // unterminated string
      const end = i; // index of the closing quote
      i += 1;
      let j = i;
      while (j < text.length && /\s/u.test(text[j] as string)) j += 1;
      if (text[j] !== ":") continue; // a value, not a key
      let key: string;
      try {
        key = JSON.parse(text.slice(start, end + 1)) as string;
      } catch {
        return true;
      }
      const level = levels[levels.length - 1];
      if (level === undefined || level === null) return true; // key outside an object
      if (level.has(key)) return true;
      level.add(key);
      continue;
    }
    if (ch === "{" || ch === "[") {
      levels.push(ch === "{" ? new Set<string>() : null);
      if (levels.length > maxDepth) return true;
    } else if (ch === "}" || ch === "]") {
      levels.pop();
    }
    i += 1;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Sealed payload (§9.4).
// ---------------------------------------------------------------------------

export interface SealedPayload {
  encryptedValue: string;
  keyId: string;
}

export type SealedPayloadResult = { ok: true; payload: SealedPayload } | { ok: false };

/**
 * Validates a PUT secret body: duplicate-free JSON of depth <= 2 with exactly
 * `encrypted_value` and `key_id` (unknown and plaintext fields are rejected),
 * a canonical standard-base64 ciphertext of 48..48+4096 bytes and a
 * syntactically valid key_id. Everything else is a generic 400.
 */
export function parseSealedPayload(text: string): SealedPayloadResult {
  if (hasDuplicateKeysOrExcessDepth(text)) return { ok: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false };
  }
  if (!isRecord(parsed)) return { ok: false };
  const keys = Object.keys(parsed);
  for (const key of keys) {
    if (key !== "encrypted_value" && key !== "key_id") return { ok: false };
  }
  if (keys.length !== 2) return { ok: false }; // both fields are required

  const encryptedValue = parsed.encrypted_value;
  const bytes = strictBase64Bytes(encryptedValue);
  if (bytes === null) return { ok: false };
  if (bytes.length < SEALED_BOX_OVERHEAD_BYTES) return { ok: false };
  if (bytes.length > SEALED_BOX_OVERHEAD_BYTES + SEALED_BOX_MAX_PLAINTEXT_BYTES) return { ok: false };

  const keyId = parsed.key_id;
  if (typeof keyId !== "string" || !CLIENT_KEY_ID_RE.test(keyId)) return { ok: false };
  return { ok: true, payload: { encryptedValue: encryptedValue as string, keyId } };
}

// ---------------------------------------------------------------------------
// Public key (§9.2) and its cache (§9.3).
// ---------------------------------------------------------------------------

export interface PublicKey {
  /** Kept as a string: GitHub sends a numeric string (§9.2). */
  keyId: string;
  /** Standard base64 of exactly 32 bytes. */
  key: string;
}

/** Validates the upstream public-key body; null -> 502 upstream_error. */
export function validatePublicKeyBody(body: unknown): PublicKey | null {
  if (!isRecord(body)) return null;
  const keyId = body.key_id;
  if (typeof keyId !== "string" || !UPSTREAM_KEY_ID_RE.test(keyId)) return null;
  const bytes = strictBase64Bytes(body.key);
  if (bytes === null || bytes.length !== PUBLIC_KEY_BYTES) return null;
  return { keyId, key: body.key as string };
}

interface CacheEntry {
  key: PublicKey;
  fetchedAt: number;
}

/**
 * Server-side in-memory cache of the upstream public key (§9.3). Never
 * persisted, never longer than 120 seconds even if a caller asks for more
 * (the config layer already rejects such a config, §4.2). A failed fetch
 * invalidates the entry: a stale key is never served after an error.
 */
export class PublicKeyCache {
  private entry: CacheEntry | null = null;
  private readonly now: () => number;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  private effectiveTtlMs(configuredSeconds: number): number {
    if (!Number.isFinite(configuredSeconds) || configuredSeconds <= 0) return 0;
    return Math.min(configuredSeconds, PUBLIC_KEY_CACHE_MAX_SECONDS) * 1000;
  }

  /** Serves the cached key while it is younger than the TTL, else refetches. */
  async get(configuredSeconds: number, fetcher: () => Promise<PublicKey>): Promise<PublicKey> {
    const ttlMs = this.effectiveTtlMs(configuredSeconds);
    if (this.entry !== null && ttlMs > 0 && this.now() - this.entry.fetchedAt < ttlMs) {
      return this.entry.key;
    }
    return this.refresh(fetcher);
  }

  /** Always fetches (PUT validation, §9.2 step 5) and replaces the entry. */
  async refresh(fetcher: () => Promise<PublicKey>): Promise<PublicKey> {
    let key: PublicKey;
    try {
      key = await fetcher();
    } catch (error) {
      this.entry = null; // never serve a stale key after a failure
      throw error;
    }
    this.entry = { key, fetchedAt: this.now() };
    return key;
  }

  reset(): void {
    this.entry = null;
  }

  /** Test introspection only: the cached key, if any. */
  peek(): PublicKey | null {
    return this.entry?.key ?? null;
  }
}

/**
 * Per-isolate cache shared by all requests of this Worker instance. Tests
 * inject their own instance through HandlerDeps.
 */
export const publicKeyCache = new PublicKeyCache();

export function resetPublicKeyCache(): void {
  publicKeyCache.reset();
}
