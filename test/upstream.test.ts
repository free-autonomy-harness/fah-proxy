import { describe, expect, it } from "vitest";
import {
  UPSTREAM_MAX_EMPTY_CHUNKS,
  UPSTREAM_MAX_RESPONSE_BYTES,
  UpstreamError,
  fetchUpstream,
  isSecondaryRateLimit,
  parseUpstreamJson,
  upstreamRetryAfter,
  upstreamUrl,
} from "../src/upstream";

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

describe("fixed origin (§3, §14 SSRF)", () => {
  it("builds every URL on api.github.com", () => {
    expect(upstreamUrl("/orgs/o/actions/variables")).toBe("https://api.github.com/orgs/o/actions/variables");
  });

  it.each(["https://evil.example/x", "//evil.example/x", "orgs/o", "/a\\b", "api.github.com/x"])(
    "rejects a non-relative path %s",
    (path) => {
      expect(() => upstreamUrl(path)).toThrow();
    },
  );

  it("sends the token only in the Authorization header with manual redirects", async () => {
    const { fetchImpl, calls } = scriptedFetch(() => new Response("{}", { status: 200 }));
    await fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "canary-token" });
    expect(calls).toHaveLength(1);
    const call = calls[0] as RecordedCall;
    expect(call.url).toBe("https://api.github.com/user");
    expect(call.init?.redirect).toBe("manual");
    expect((call.init?.headers as Record<string, string>)["Authorization"]).toBe("Bearer canary-token");
  });
});

describe("response size limit (§11.3)", () => {
  it("accepts exactly 1 MiB", async () => {
    const { fetchImpl } = scriptedFetch(() => new Response(bytes(UPSTREAM_MAX_RESPONSE_BYTES)));
    const response = await fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" });
    expect(response.body.length).toBe(UPSTREAM_MAX_RESPONSE_BYTES);
  });

  it("rejects 1 MiB + 1 byte while streaming", async () => {
    const { fetchImpl } = scriptedFetch(() => new Response(bytes(UPSTREAM_MAX_RESPONSE_BYTES + 1)));
    await expect(fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" })).rejects.toMatchObject({
      code: "too_large",
    });
  });

  it("rejects an endless stream of zero-length chunks instead of reading forever", async () => {
    const { fetchImpl } = scriptedFetch(() => new Response(endlessEmptyChunks()));
    await expect(fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" })).rejects.toMatchObject({
      code: "too_large",
    });
  });

  it("tolerates the empty-chunk budget before real bytes", async () => {
    const empties = Array.from({ length: UPSTREAM_MAX_EMPTY_CHUNKS }, () => new Uint8Array(0));
    const { fetchImpl } = scriptedFetch(() => new Response(streamOf([...empties, bytes(3)])));
    const response = await fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" });
    expect(response.body.length).toBe(3);
  });

  it("rejects one zero-length chunk over the budget", async () => {
    const empties = Array.from({ length: UPSTREAM_MAX_EMPTY_CHUNKS + 1 }, () => new Uint8Array(0));
    const { fetchImpl } = scriptedFetch(() => new Response(streamOf([...empties, bytes(3)])));
    await expect(fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" })).rejects.toMatchObject({
      code: "too_large",
    });
  });

  it("rejects an oversized declared Content-Length early", async () => {
    const { fetchImpl } = scriptedFetch(
      () =>
        new Response(bytes(4), {
          headers: { "Content-Length": String(UPSTREAM_MAX_RESPONSE_BYTES + 1) },
        }),
    );
    await expect(fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t" })).rejects.toMatchObject({
      code: "too_large",
    });
  });
});

describe("timeout and transport errors (§11.3, §11.4)", () => {
  it("aborts after the timeout", async () => {
    const hanging = ((_input: string | URL | Request, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      })) as typeof fetch;
    await expect(fetchUpstream(hanging, { method: "GET", path: "/user", token: "t", timeoutMs: 10 })).rejects.toMatchObject({
      code: "timeout",
    });
  });

  it("aborts a body stream that never yields another chunk", async () => {
    // A fetch implementation whose body ignores the abort signal: the timeout
    // must still settle the request instead of hanging on reader.read().
    let cancelled = false;
    const stalled = new ReadableStream<Uint8Array>({
      pull() {
        return new Promise<void>(() => {});
      },
      cancel() {
        cancelled = true;
      },
    });
    const { fetchImpl } = scriptedFetch(() => new Response(stalled, { status: 200 }));
    await expect(
      fetchUpstream(fetchImpl, { method: "GET", path: "/user", token: "t", timeoutMs: 10 }),
    ).rejects.toMatchObject({ code: "timeout" });
    expect(cancelled).toBe(true);
  });

  it("maps a network failure to its own code", async () => {
    const failing = (async () => {
      throw new TypeError("network down");
    }) as typeof fetch;
    await expect(fetchUpstream(failing, { method: "GET", path: "/user", token: "t" })).rejects.toMatchObject({
      code: "network",
    });
  });

  it("never puts the token or URL into the error", async () => {
    const failing = (async () => {
      throw new Error("SECRET detail");
    }) as typeof fetch;
    const error = await fetchUpstream(failing, { method: "GET", path: "/user", token: "canary-token" }).catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(UpstreamError);
    expect(String((error as Error).message)).not.toContain("canary-token");
    expect(String((error as Error).message)).not.toContain("SECRET detail");
  });
});

describe("JSON parsing", () => {
  it("parses a valid body and rejects garbage with invalid_json", () => {
    expect(parseUpstreamJson(new TextEncoder().encode('{"a":1}'))).toEqual({ a: 1 });
    expect(() => parseUpstreamJson(new TextEncoder().encode("{not json"))).toThrowError(UpstreamError);
    try {
      parseUpstreamJson(new TextEncoder().encode("{not json"));
    } catch (error) {
      expect((error as UpstreamError).code).toBe("invalid_json");
    }
  });
});

describe("upstream rate-limit classification (§11.4)", () => {
  it("caps Retry-After at 60 seconds", () => {
    expect(upstreamRetryAfter(new Headers({ "Retry-After": "120" }))).toBe(60);
    expect(upstreamRetryAfter(new Headers({ "Retry-After": "5" }))).toBe(5);
    expect(upstreamRetryAfter(new Headers({ "Retry-After": "0" }))).toBe(60);
    expect(upstreamRetryAfter(new Headers({ "Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT" }))).toBe(60);
    expect(upstreamRetryAfter(new Headers())).toBe(60);
  });

  it("recognizes a 403 secondary limit only with Retry-After or an exhausted budget", () => {
    expect(isSecondaryRateLimit(403, new Headers({ "Retry-After": "10" }))).toBe(true);
    expect(isSecondaryRateLimit(403, new Headers({ "X-RateLimit-Remaining": "0" }))).toBe(true);
    expect(isSecondaryRateLimit(403, new Headers({ "X-RateLimit-Remaining": "4" }))).toBe(false);
    expect(isSecondaryRateLimit(429, new Headers({ "Retry-After": "10" }))).toBe(false);
  });
});
