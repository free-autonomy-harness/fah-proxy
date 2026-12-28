// Bounded GitHub API fetch shared by the auth checks and the App credential
// layer (PROXY_V1 §11.3, §11.4).
//
// Same limits as the Actions upstream client (src/upstream.ts, which reuses
// these constants): fixed origin (callers pass only api.github.com URLs built
// server-side), `redirect: "manual"`, a 10 second timeout covering headers and
// the response body, and a 1 MiB cap on the response body enforced while
// streaming.
//
// Errors carry only a short code (and, when headers already arrived, the
// upstream status). Never a body, header, JWT or token.

export const GITHUB_FETCH_TIMEOUT_MS = 10_000;
export const GITHUB_FETCH_MAX_RESPONSE_BYTES = 1024 * 1024;
/**
 * The byte cap bounds every chunk that carries bytes, but an endless stream of
 * zero-length chunks would never trip it. Empty reads get their own small
 * budget: a stream that exceeds it is treated as oversized, not read forever.
 */
export const GITHUB_FETCH_MAX_EMPTY_CHUNKS = 16;

export type LimitedFetchErrorCode = "network" | "timeout" | "too_large";

export class LimitedFetchError extends Error {
  readonly code: LimitedFetchErrorCode;
  /** Upstream status once headers arrived (body-only failure); null otherwise. */
  readonly responseStatus: number | null;

  constructor(code: LimitedFetchErrorCode, responseStatus: number | null = null) {
    super(code);
    this.name = "LimitedFetchError";
    this.code = code;
    this.responseStatus = responseStatus;
  }
}

export interface FetchLimits {
  /** Test seam; defaults to GITHUB_FETCH_TIMEOUT_MS. */
  timeoutMs?: number;
  /** Test seam; defaults to GITHUB_FETCH_MAX_RESPONSE_BYTES. */
  maxBytes?: number;
}

export interface LimitedFetchResponse {
  status: number;
  headers: Headers;
  /** Body bytes; null when `keepBody` declined to buffer this status. */
  body: Uint8Array | null;
}

export interface LimitedFetchOptions extends FetchLimits {
  /**
   * Read the body only for statuses the caller will parse; bodies of other
   * statuses are cancelled instead of buffered. Defaults to reading all.
   */
  keepBody?: (status: number) => boolean;
}

/**
 * Waits for `promise` unless `signal` aborts first. The original promise is
 * never left with an unhandled rejection.
 */
async function raceAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  promise.catch(() => {});
  if (signal.aborted) throw new LimitedFetchError("timeout");
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(new LimitedFetchError("timeout"));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  aborted.catch(() => {});
  try {
    return await Promise.race([promise, aborted]);
  } finally {
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

/** Reads a response body while enforcing `maxBytes`; never buffers more. */
export async function readBoundedBody(
  response: Response,
  maxBytes: number = GITHUB_FETCH_MAX_RESPONSE_BYTES,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(0);
  const declared = response.headers.get("content-length");
  if (declared !== null && /^[0-9]+$/u.test(declared) && Number(declared) > maxBytes) {
    response.body.cancel().catch(() => {});
    throw new LimitedFetchError("too_large", response.status);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let empty = 0;
  try {
    for (;;) {
      const read = reader.read();
      const { done, value } = signal === undefined ? await read : await raceAbort(read, signal);
      if (done) break;
      if (value === undefined || value.byteLength === 0) {
        if (++empty > GITHUB_FETCH_MAX_EMPTY_CHUNKS) {
          reader.cancel().catch(() => {});
          throw new LimitedFetchError("too_large", response.status);
        }
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        reader.cancel().catch(() => {});
        throw new LimitedFetchError("too_large", response.status);
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof LimitedFetchError) {
      if (error.code === "timeout") reader.cancel().catch(() => {});
      throw new LimitedFetchError(error.code, response.status);
    }
    throw new LimitedFetchError("network", response.status);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * One bounded GitHub request: manual redirects, 10 s timeout across the whole
 * exchange, 1 MiB body cap. Throws only LimitedFetchError.
 */
export async function fetchLimited(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  options: LimitedFetchOptions = {},
): Promise<LimitedFetchResponse> {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, options.timeoutMs ?? GITHUB_FETCH_TIMEOUT_MS);

  try {
    let request: Promise<Response>;
    try {
      request = fetchImpl(url, { ...init, redirect: "manual", signal: controller.signal });
    } catch {
      // A synchronous throw from a non-compliant fetch implementation.
      throw new LimitedFetchError(timedOut ? "timeout" : "network");
    }
    let response: Response;
    try {
      response = await raceAbort(request, controller.signal);
    } catch (error) {
      // A late response after the abort must release its body.
      request.then((late) => late.body?.cancel().catch(() => {})).catch(() => {});
      if (timedOut) throw new LimitedFetchError("timeout");
      if (error instanceof LimitedFetchError) throw error;
      throw new LimitedFetchError("network");
    }
    if (options.keepBody !== undefined && !options.keepBody(response.status)) {
      response.body?.cancel().catch(() => {});
      return { status: response.status, headers: response.headers, body: null };
    }
    try {
      const body = await readBoundedBody(
        response,
        options.maxBytes ?? GITHUB_FETCH_MAX_RESPONSE_BYTES,
        controller.signal,
      );
      return { status: response.status, headers: response.headers, body };
    } catch (error) {
      const code: LimitedFetchErrorCode =
        error instanceof LimitedFetchError
          ? timedOut && error.code === "network"
            ? "timeout"
            : error.code
          : timedOut
            ? "timeout"
            : "network";
      throw new LimitedFetchError(code, response.status);
    }
  } finally {
    clearTimeout(timer);
  }
}

/** Parses a bounded body as JSON (caller has already checked the status). */
export function parseJsonBody(body: Uint8Array | null): unknown {
  if (body === null) throw new LimitedFetchError("network");
  return JSON.parse(new TextDecoder().decode(body));
}
