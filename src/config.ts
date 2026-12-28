// Fail-closed configuration for the fah-proxy Worker (PROXY_V1 §4, §7.1).
//
// Values come from wrangler.toml [vars] or Cloudflare secret bindings. This
// module never logs or echoes a value: callers only learn that the config is
// invalid (the HTTP layer answers 503 config_invalid without details).

import {
  parseRateLimits,
  type DurableObjectNamespaceLike,
  type RateLimits,
} from "./rate-limit";

export interface Env {
  // Non-secret vars (wrangler.toml [vars]).
  GITHUB_ORG?: string;
  OWNER_USER_ID?: string;
  ALLOWED_ORIGIN?: string;
  GITHUB_APP_ID?: string;
  ALLOWED_SECRET_NAMES?: string;
  SECRET_VISIBILITY?: string;
  SELECTED_REPOSITORY_IDS?: string;
  PROXY_READ_ONLY?: string;
  PUBLIC_KEY_CACHE_SECONDS?: string;
  RATE_LIMIT_AUTH_PER_MIN?: string;
  RATE_LIMIT_READ_PER_MIN?: string;
  RATE_LIMIT_WRITE_PER_MIN?: string;
  RATE_LIMIT_COMMON_PER_MIN?: string;
  // Secret bindings (`wrangler secret put`), never in wrangler.toml.
  GITHUB_APP_PRIVATE_KEY?: string;
  DEPLOYMENT_SALT?: string;
  // Durable Object binding (§12).
  RATE_LIMITER?: DurableObjectNamespaceLike;
}

/** Canonical secret/variable name (§6.1). */
export const SECRET_NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

const GITHUB_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
const OWNER_ID_RE = /^[0-9]{1,16}$/;
const APP_ID_RE = /^[0-9]{1,20}$/;
const MAX_ALLOWLIST_ENTRIES = 256;

export type SecretVisibility = "all" | "private" | "selected";

export interface AppPrivateKey {
  format: "pkcs8" | "pkcs1";
  /** PKCS#8 DER; PKCS#1 input is deterministically wrapped. Never log. */
  pkcs8: Uint8Array;
}

export interface Config {
  githubOrg: string;
  ownerUserId: number;
  allowedOrigin: string;
  githubAppId: string;
  appPrivateKey: AppPrivateKey;
  deploymentSalt: string;
  allowedSecretNames: ReadonlySet<string>;
  secretVisibility: SecretVisibility;
  selectedRepositoryIds: readonly number[];
  readOnly: boolean;
  publicKeyCacheSeconds: number;
  rateLimits: RateLimits;
}

export type ConfigParseResult = { ok: true; config: Config } | { ok: false; field: string };

function fail(field: string): ConfigParseResult {
  return { ok: false, field };
}

// ---------------------------------------------------------------------------
// PEM / DER validation of the GitHub App private key.
// ---------------------------------------------------------------------------

const DER_INTEGER = 0x02;
const DER_BIT_STRING = 0x03;
const DER_OCTET_STRING = 0x04;
const DER_NULL = 0x05;
const DER_OID = 0x06;
const DER_SEQUENCE = 0x30;

// 1.2.840.113549.1.1.1 rsaEncryption
const RSA_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

interface Tlv {
  tag: number;
  valueStart: number;
  valueEnd: number;
}

function readTlv(bytes: Uint8Array, offset: number, end: number): Tlv | null {
  if (offset + 2 > end) return null;
  const tag = bytes[offset];
  if (tag === undefined || (tag & 0x1f) === 0x1f) return null; // no multi-byte tags needed
  let cursor = offset + 1;
  let length = bytes[cursor];
  if (length === undefined) return null;
  cursor += 1;
  if ((length & 0x80) !== 0) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) return null; // indefinite or absurd length
    length = 0;
    for (let i = 0; i < count; i++) {
      const byte = bytes[cursor];
      if (byte === undefined) return null;
      if (i === 0 && byte === 0) return null; // non-minimal length encoding
      length = length * 256 + byte;
      cursor += 1;
    }
    if (length < 0x80) return null; // DER requires the short form here
  }
  const valueStart = cursor;
  const valueEnd = valueStart + length;
  if (valueEnd > end) return null;
  return { tag, valueStart, valueEnd };
}

function isPositiveInteger(bytes: Uint8Array, tlv: Tlv): boolean {
  const length = tlv.valueEnd - tlv.valueStart;
  if (length < 1) return false;
  const first = bytes[tlv.valueStart];
  if (first === undefined || (first & 0x80) !== 0) return false; // negative
  if (length > 1 && first === 0x00) {
    const second = bytes[tlv.valueStart + 1];
    if (second !== undefined && (second & 0x80) === 0) return false; // non-minimal
  }
  return true;
}

/** RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }. */
function isRsaPrivateKeyDer(der: Uint8Array): boolean {
  const outer = readTlv(der, 0, der.length);
  if (!outer || outer.tag !== DER_SEQUENCE || outer.valueEnd !== der.length) return false;
  const version = readTlv(der, outer.valueStart, outer.valueEnd);
  if (!version || version.tag !== DER_INTEGER) return false;
  if (version.valueEnd - version.valueStart !== 1 || der[version.valueStart] !== 0) return false;
  let cursor = version.valueEnd;
  let integers = 0;
  let modulusNonZero = false;
  while (cursor < outer.valueEnd) {
    const tlv = readTlv(der, cursor, outer.valueEnd);
    if (!tlv || tlv.tag !== DER_INTEGER || !isPositiveInteger(der, tlv)) return false;
    if (integers === 0) {
      for (let i = tlv.valueStart; i < tlv.valueEnd; i++) {
        if (der[i] !== 0) {
          modulusNonZero = true;
          break;
        }
      }
    }
    integers += 1;
    cursor = tlv.valueEnd;
  }
  // n, e, d, p, q, dp, dq, qinv after the version.
  return integers === 8 && modulusNonZero;
}

/** PKCS#8 ::= SEQUENCE { version, AlgorithmIdentifier, OCTET STRING key }. */
function isPkcs8Der(der: Uint8Array): boolean {
  const outer = readTlv(der, 0, der.length);
  if (!outer || outer.tag !== DER_SEQUENCE || outer.valueEnd !== der.length) return false;
  const version = readTlv(der, outer.valueStart, outer.valueEnd);
  if (!version || version.tag !== DER_INTEGER) return false;
  if (version.valueEnd - version.valueStart !== 1 || der[version.valueStart] !== 0) return false;
  const algorithm = readTlv(der, version.valueEnd, outer.valueEnd);
  if (!algorithm || algorithm.tag !== DER_SEQUENCE) return false;
  const oid = readTlv(der, algorithm.valueStart, algorithm.valueEnd);
  if (!oid || oid.tag !== DER_OID || oid.valueEnd - oid.valueStart !== RSA_OID.length) return false;
  for (let i = 0; i < RSA_OID.length; i++) {
    if (der[oid.valueStart + i] !== RSA_OID[i]) return false;
  }
  const octet = readTlv(der, algorithm.valueEnd, outer.valueEnd);
  if (!octet || octet.tag !== DER_OCTET_STRING) return false;
  if (octet.valueEnd !== outer.valueEnd) return false;
  return isRsaPrivateKeyDer(der.subarray(octet.valueStart, octet.valueEnd));
}

function concat(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  let rest = length;
  while (rest > 0) {
    bytes.unshift(rest & 0xff);
    rest = Math.floor(rest / 256);
  }
  return [0x80 | bytes.length, ...bytes];
}

function derTlv(tag: number, value: Uint8Array): Uint8Array {
  const header = [tag, ...derLength(value.length)];
  return concat(Uint8Array.from(header), value);
}

/** Deterministic PKCS#1 -> PKCS#8 wrapper (§7.1). */
export function wrapPkcs1InPkcs8(pkcs1: Uint8Array): Uint8Array {
  const algorithm = derTlv(
    DER_SEQUENCE,
    concat(derTlv(DER_OID, Uint8Array.from(RSA_OID)), Uint8Array.from([DER_NULL, 0x00])),
  );
  const version = Uint8Array.from([DER_INTEGER, 0x01, 0x00]);
  return derTlv(DER_SEQUENCE, concat(version, algorithm, derTlv(DER_OCTET_STRING, pkcs1)));
}

function decodeBase64(body: string): Uint8Array | null {
  try {
    const binary = atob(body);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/**
 * Accepts PKCS#8 (`BEGIN PRIVATE KEY`) or PKCS#1 (`BEGIN RSA PRIVATE KEY`,
 * GitHub's format) and returns normalized PKCS#8 DER, or null when the PEM is
 * not a structurally valid RSA private key.
 */
export function parsePemPrivateKey(pem: string): AppPrivateKey | null {
  const text = pem.trim();
  const variants: ReadonlyArray<readonly ["pkcs8" | "pkcs1", string]> = [
    ["pkcs8", "PRIVATE KEY"],
    ["pkcs1", "RSA PRIVATE KEY"],
  ];
  for (const [format, label] of variants) {
    const begin = `-----BEGIN ${label}-----`;
    const end = `-----END ${label}-----`;
    if (!text.startsWith(begin) || !text.endsWith(end)) continue;
    const body = text.slice(begin.length, text.length - end.length).replace(/\s+/g, "");
    if (body.length === 0 || body.length % 4 !== 0) return null;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null;
    const der = decodeBase64(body);
    if (der === null) return null;
    if (format === "pkcs8") {
      return isPkcs8Der(der) ? { format, pkcs8: der } : null;
    }
    return isRsaPrivateKeyDer(der) ? { format, pkcs8: wrapPkcs1InPkcs8(der) } : null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Parsing.
// ---------------------------------------------------------------------------

export function isValidOrigin(value: string): boolean {
  if (value.length === 0 || value.length > 200) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  // Exact https origin: no path, no trailing slash, no query/hash/credentials,
  // and a plain DNS hostname (no wildcard, underscore or empty labels).
  if (url.protocol !== "https:" || url.origin !== value) return false;
  if (url.username !== "" || url.password !== "") return false;
  const hostname = url.hostname;
  if (hostname.length === 0 || hostname.length > 253) return false;
  const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  return new RegExp(`^(?:${label}\\.)*${label}$`).test(hostname);
}

function parseAllowlist(raw: string | undefined): Set<string> | null {
  if (typeof raw !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length > MAX_ALLOWLIST_ENTRIES) return null;
  const names = new Set<string>();
  for (const entry of parsed) {
    if (typeof entry !== "string" || !SECRET_NAME_RE.test(entry)) return null;
    names.add(entry);
  }
  return names;
}

function parseSelectedRepositoryIds(raw: string | undefined): number[] | null {
  if (raw === undefined || raw === "") return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  const ids = new Set<number>();
  for (const entry of parsed) {
    if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry <= 0) return null;
    ids.add(entry);
  }
  return [...ids].sort((a, b) => a - b);
}

function parseCacheSeconds(raw: string | undefined): number | null {
  if (raw === undefined) return 120;
  if (!/^[0-9]{1,3}$/.test(raw)) return null;
  const value = Number(raw);
  return value <= 120 ? value : null;
}

export function parseConfig(env: Env): ConfigParseResult {
  const githubOrg = env.GITHUB_ORG;
  if (typeof githubOrg !== "string" || !GITHUB_LOGIN_RE.test(githubOrg)) return fail("GITHUB_ORG");

  const ownerRaw = env.OWNER_USER_ID;
  if (typeof ownerRaw !== "string" || !OWNER_ID_RE.test(ownerRaw)) return fail("OWNER_USER_ID");
  const ownerUserId = Number(ownerRaw);
  if (!Number.isSafeInteger(ownerUserId) || ownerUserId <= 0) return fail("OWNER_USER_ID");

  const allowedOrigin = env.ALLOWED_ORIGIN;
  if (typeof allowedOrigin !== "string" || !isValidOrigin(allowedOrigin)) return fail("ALLOWED_ORIGIN");

  const githubAppId = env.GITHUB_APP_ID;
  if (
    typeof githubAppId !== "string" ||
    !APP_ID_RE.test(githubAppId) ||
    !Number.isSafeInteger(Number(githubAppId)) ||
    Number(githubAppId) <= 0
  ) {
    return fail("GITHUB_APP_ID");
  }

  const keyPem = env.GITHUB_APP_PRIVATE_KEY;
  if (typeof keyPem !== "string") return fail("GITHUB_APP_PRIVATE_KEY");
  const appPrivateKey = parsePemPrivateKey(keyPem);
  if (appPrivateKey === null) return fail("GITHUB_APP_PRIVATE_KEY");

  const deploymentSalt = env.DEPLOYMENT_SALT;
  if (typeof deploymentSalt !== "string" || new TextEncoder().encode(deploymentSalt).length < 32) {
    return fail("DEPLOYMENT_SALT");
  }

  const allowedSecretNames = parseAllowlist(env.ALLOWED_SECRET_NAMES);
  if (allowedSecretNames === null) return fail("ALLOWED_SECRET_NAMES");

  const secretVisibility = env.SECRET_VISIBILITY;
  if (secretVisibility !== "all" && secretVisibility !== "private" && secretVisibility !== "selected") {
    return fail("SECRET_VISIBILITY");
  }

  const selectedRepositoryIds = parseSelectedRepositoryIds(env.SELECTED_REPOSITORY_IDS);
  if (selectedRepositoryIds === null) return fail("SELECTED_REPOSITORY_IDS");
  if (secretVisibility === "selected" && selectedRepositoryIds.length === 0) {
    return fail("SELECTED_REPOSITORY_IDS");
  }
  if (secretVisibility !== "selected" && selectedRepositoryIds.length > 0) {
    return fail("SELECTED_REPOSITORY_IDS");
  }

  // Only the exact string "false" enables writes; everything else is read-only.
  const readOnly = env.PROXY_READ_ONLY !== "false";

  const publicKeyCacheSeconds = parseCacheSeconds(env.PUBLIC_KEY_CACHE_SECONDS);
  if (publicKeyCacheSeconds === null) return fail("PUBLIC_KEY_CACHE_SECONDS");

  const rateLimits = parseRateLimits(env);
  if (rateLimits === null) return fail("RATE_LIMIT");

  return {
    ok: true,
    config: {
      githubOrg,
      ownerUserId,
      allowedOrigin,
      githubAppId,
      appPrivateKey,
      deploymentSalt,
      allowedSecretNames,
      secretVisibility,
      selectedRepositoryIds,
      readOnly,
      publicKeyCacheSeconds,
      rateLimits,
    },
  };
}
