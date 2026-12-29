// Fixed-origin GitHub API client (PROXY_V1 §3, §11.3, §11.4).
//
// Every call goes to https://api.github.com - never to a client-supplied URL -
// with `redirect: "manual"` (a 3xx is an error, never followed), a 10 second
// timeout covering the whole exchange (headers and body) and a 1 MiB cap on
// the response body, enforced while streaming.
//
// Errors carry only a short code: never an upstream body, header or token.

import { GITHUB_API } from "./auth";

export const UPSTREAM_TIMEOUT_MS = 10_000;
export const UPSTREAM_MAX_RESPONSE_BYTES = 1024 * 1024;
export const UPSTREAM_RETRY_AFTER_CAP_SECONDS = 60;
/**
 * The byte cap bounds every chunk that carries bytes, but an endless stream of
 * zero-length chunks would never trip it. Empty reads get their own small
 * budget: a stream that exceeds it is treated as oversized, not read forever.
 */
export const UPSTREAM_MAX_EMPTY_CHUNKS = 16;

export type UpstreamErrorCode = "network" | "timeout" | "too_large" | "invalid_json";

export class UpstreamError extends Error {
  readonly code: UpstreamErrorCode;

  constructor(code: UpstreamErrorCode) {
    super(code);
    this.name = "UpstreamError";
    this.code = code;
  }
}

export interface UpstreamRequest {
  /** PR3a only issues "GET"; "PUT"/"DELETE" are forward-declared for PR3b writes. */
  method: "GET" | "PUT" | "DELETE";
  /** Path on api.github.com, always starting with exactly one "/". */
  path: string;
  /** Installation or user token. Never logged. */
  token: string;
  /** Forward-declared for PR3b sealed writes; unused (and ignored) for GET. */
  body?: string;
  /** Forward-declared for PR3b, paired with `body`; ignored for GET. */
  contentType?: string;
  /** Test seam; defaults to UPSTREAM_TIMEOUT_MS. */
  timeoutMs?: number;
}

export interface UpstreamResponse {
  status: number;
  headers: Headers;
  body: Uint8Array;
}

/**
 * The one and only origin. The path is always built server-side from config and
 * canonical names; anything that could carry a host is rejected.
 */
export function upstreamUrl(path: string): string {
  if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\") || /^[a-z][a-z0-9+.-]*:/iu.test(path)) {
    throw new Error("upstream path must be relative to the fixed origin");
  }
  return `${GITHUB_API}${path}`;
}

/**
 * One body read that also settles when `signal` aborts. A fetch
 * implementation is expected to error its body on abort, but the timeout must
 * not depend on that: a stalled stream holds the request forever otherwise.
 */
async function readChunkWithAbort(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  signal: AbortSignal | undefined,
) {
  const read = reader.read();
  if (signal === undefined) return read;
  read.catch(() => {});
  if (signal.aborted) throw new UpstreamError("timeout");
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(new UpstreamError("timeout"));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  aborted.catch(() => {});
  try {
    return await Promise.race([read, aborted]);
  } finally {
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

/** Reads a response body while enforcing `maxBytes`; never buffers more. */
export async function readLimitedBody(
  response: Response,
  maxBytes: number = UPSTREAM_MAX_RESPONSE_BYTES,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let empty = 0;
  try {
    for (;;) {
      const { done, value } = await readChunkWithAbort(reader, signal);
      if (done) break;
      if (value === undefined || value.byteLength === 0) {
        if (++empty > UPSTREAM_MAX_EMPTY_CHUNKS) {
          await reader.cancel().catch(() => {});
          throw new UpstreamError("too_large");
        }
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new UpstreamError("too_large");
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof UpstreamError) {
      if (error.code === "timeout") reader.cancel().catch(() => {});
      throw error;
    }
    throw new UpstreamError("network");
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function fetchUpstream(fetchImpl: typeof fetch, request: UpstreamRequest): Promise<UpstreamResponse> {
  const url = upstreamUrl(request.path);
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, request.timeoutMs ?? UPSTREAM_TIMEOUT_MS);

  try {
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${request.token}`,
      "User-Agent": "fah-proxy",
    };
    if (request.contentType !== undefined) headers["Content-Type"] = request.contentType;

    const response = await fetchImpl(url, {
      method: request.method,
      headers,
      redirect: "manual",
      signal: controller.signal,
      ...(request.body !== undefined ? { body: request.body } : {}),
    });

    // Cheap early rejection when upstream declares an oversized body; the
    // streaming cap below still applies when it lies or omits the header.
    const declared = response.headers.get("content-length");
    if (declared !== null && /^[0-9]+$/u.test(declared) && Number(declared) > UPSTREAM_MAX_RESPONSE_BYTES) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamError("too_large");
    }

    const body = await readLimitedBody(response, UPSTREAM_MAX_RESPONSE_BYTES, controller.signal);
    return { status: response.status, headers: response.headers, body };
  } catch (error) {
    if (error instanceof UpstreamError) {
      if (timedOut && error.code === "network") throw new UpstreamError("timeout");
      throw error;
    }
    throw new UpstreamError(timedOut ? "timeout" : "network");
  } finally {
    clearTimeout(timer);
  }
}

export function parseUpstreamJson(body: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder().decode(body));
  } catch {
    throw new UpstreamError("invalid_json");
  }
}

/** `min(upstream Retry-After, 60)`, never more than 60s (§11.4). */
export function upstreamRetryAfter(headers: Headers): number {
  const raw = headers.get("retry-after");
  const seconds = raw !== null && /^[0-9]{1,6}$/u.test(raw.trim()) ? Number(raw.trim()) : Number.NaN;
  if (!Number.isFinite(seconds) || seconds <= 0) return UPSTREAM_RETRY_AFTER_CAP_SECONDS;
  return Math.min(Math.max(seconds, 1), UPSTREAM_RETRY_AFTER_CAP_SECONDS);
}

/** GitHub secondary rate limit: 403 with Retry-After or an exhausted budget. */
export function isSecondaryRateLimit(status: number, headers: Headers): boolean {
  if (status !== 403) return false;
  if (headers.get("retry-after") !== null) return true;
  return headers.get("x-ratelimit-remaining") === "0";
}
