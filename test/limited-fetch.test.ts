// Bounded GitHub fetch helper (PROXY_V1 §11.3): manual redirects, 10 s
// timeout across headers and body, 1 MiB streaming cap, error taxonomy.

import { describe, expect, it } from "vitest";
import {
  GITHUB_FETCH_MAX_EMPTY_CHUNKS,
  GITHUB_FETCH_MAX_RESPONSE_BYTES,
  LimitedFetchError,
  fetchLimited,
  parseJsonBody,
} from "../src/limited-fetch";

interface RecordedCall {
  url: string;
  init?: RequestInit;
}

function scriptedFetch(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>,
): { fetchImpl: typeof fetch; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    calls.push({ url, ...(init ? { init } : {}) });
    return handler(url, init);
  }) as typeof fetch;
  return { fetchImpl, calls };
}

function bytes(length: number): Uint8Array {
  return new Uint8Array(length).fill(0x61);
}

function streamOf(chunks: readonly Uint8Array[]): ReadableStream<Uint8Array> {
  const iterator = chunks[Symbol.iterator]();
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      const next = iterator.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
  });
}

function endlessEmptyChunks(): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(new Uint8Array(0));
    },
  });
}

/** A fetch that resolves only when its AbortSignal aborts. */
function hangingFetch(): { fetchImpl: typeof fetch; aborted: () => boolean } {
  let aborted = false;
  const fetchImpl = ((_input: string | URL | Request, init?: RequestInit) => {
    return new Promise<Response>((_resolve, reject) => {
      const signal = init?.signal;
      if (signal?.aborted) {
        aborted = true;
        reject(new DOMException("aborted", "AbortError"));
        return;
      }
      signal?.addEventListener(
        "abort",
        () => {
          aborted = true;
          reject(new DOMException("aborted", "AbortError"));
        },
        { once: true },
      );
    });
  }) as typeof fetch;
  return { fetchImpl, aborted: () => aborted };
}

async function expectLimitedError(
  promise: Promise<unknown>,
  code: string,
  responseStatus: number | null = null,
): Promise<LimitedFetchError> {
  const error = await promise.then(
    () => null,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(LimitedFetchError);
  const limited = error as LimitedFetchError;
  expect(limited.code).toBe(code);
  expect(limited.responseStatus).toBe(responseStatus);
  return limited;
}

describe("fetchLimited baseline (§11.3)", () => {
  it("sends a manual-redirect request with the abort signal and returns body bytes", async () => {
    const { fetchImpl, calls } = scriptedFetch(
      () => new Response('{"ok":true}', { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    const response = await fetchLimited(fetchImpl, "https://api.github.com/user", {
      method: "GET",
      headers: { Authorization: "Bearer canary" },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    expect(parseJsonBody(response.body)).toEqual({ ok: true });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://api.github.com/user");
    expect(calls[0]?.init?.redirect).toBe("manual");
    expect(calls[0]?.init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("keeps the body only for statuses selected by keepBody and cancels the others", async () => {
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes(16));
      },
      cancel() {
        cancelled = true;
      },
    });
    const { fetchImpl } = scriptedFetch(() => new Response(stream, { status: 404 }));
    const response = await fetchLimited(
      fetchImpl,
      "https://api.github.com/orgs/o/installation",
      { method: "GET" },
      { keepBody: (status) => status === 200 },
    );
    expect(response.status).toBe(404);
    expect(response.body).toBeNull();
    expect(cancelled).toBe(true);
  });

  it("accepts exactly 1 MiB and rejects 1 MiB + 1 byte while streaming", async () => {
    const exact = scriptedFetch(() => new Response(bytes(GITHUB_FETCH_MAX_RESPONSE_BYTES)));
    const ok = await fetchLimited(exact.fetchImpl, "https://api.github.com/user", { method: "GET" });
    expect(ok.body?.length).toBe(GITHUB_FETCH_MAX_RESPONSE_BYTES);

    const over = scriptedFetch(() => new Response(bytes(GITHUB_FETCH_MAX_RESPONSE_BYTES + 1)));
    await expectLimitedError(
      fetchLimited(over.fetchImpl, "https://api.github.com/user", { method: "GET" }),
      "too_large",
      200,
    );
  });

  it("rejects an oversized declared Content-Length early", async () => {
    const { fetchImpl } = scriptedFetch(
      () =>
        new Response(bytes(4), {
          headers: { "Content-Length": String(GITHUB_FETCH_MAX_RESPONSE_BYTES + 1) },
        }),
    );
    await expectLimitedError(
      fetchLimited(fetchImpl, "https://api.github.com/user", { method: "GET" }),
      "too_large",
      200,
    );
  });

  it("rejects an endless stream of zero-length chunks instead of reading forever", async () => {
    const { fetchImpl } = scriptedFetch(() => new Response(endlessEmptyChunks()));
    await expectLimitedError(
      fetchLimited(fetchImpl, "https://api.github.com/user", { method: "GET" }),
      "too_large",
      200,
    );
  });

  it("tolerates the empty-chunk budget before real bytes", async () => {
    const empties = Array.from({ length: GITHUB_FETCH_MAX_EMPTY_CHUNKS }, () => new Uint8Array(0));
    const { fetchImpl } = scriptedFetch(() => new Response(streamOf([...empties, bytes(3)])));
    const response = await fetchLimited(fetchImpl, "https://api.github.com/user", { method: "GET" });
    expect(response.body?.length).toBe(3);
  });
});

describe("fetchLimited timeout and transport errors (§11.3, §11.4)", () => {
  it("aborts a hanging fetch after the timeout", async () => {
    const hanging = hangingFetch();
    await expectLimitedError(
      fetchLimited(hanging.fetchImpl, "https://api.github.com/user", { method: "GET" }, { timeoutMs: 10 }),
      "timeout",
      null,
    );
    expect(hanging.aborted()).toBe(true);
  });

  it("aborts a hanging response body after the timeout even once headers arrived", async () => {
    let cancelled = false;
    const fetchImpl = (async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("{"));
          // Never closes: the body stalls mid-stream.
        },
        cancel() {
          cancelled = true;
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch;
    await expectLimitedError(
      fetchLimited(fetchImpl, "https://api.github.com/user", { method: "GET" }, { timeoutMs: 10 }),
      "timeout",
      200,
    );
    expect(cancelled).toBe(true);
  });

  it("defaults to a 10 second timeout and exposes it as a named constant", async () => {
    const { GITHUB_FETCH_TIMEOUT_MS } = await import("../src/limited-fetch");
    expect(GITHUB_FETCH_TIMEOUT_MS).toBe(10_000);
  });

  it("maps a network failure to its own code without status", async () => {
    const failing = (async () => {
      throw new TypeError("network SECRET detail");
    }) as typeof fetch;
    const error = await expectLimitedError(
      fetchLimited(failing, "https://api.github.com/user", { method: "GET" }),
      "network",
      null,
    );
    expect(String(error)).not.toContain("SECRET");
  });

  it("never puts the token or URL into the error", async () => {
    const failing = (async () => {
      throw new Error("canary-token SECRET detail");
    }) as typeof fetch;
    const error = await fetchLimited(
      failing,
      "https://api.github.com/user",
      { method: "GET", headers: { Authorization: "Bearer canary-token" } },
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(LimitedFetchError);
    expect(String((error as Error).message)).not.toContain("canary-token");
    expect(String((error as Error).message)).not.toContain("SECRET");
  });
});
