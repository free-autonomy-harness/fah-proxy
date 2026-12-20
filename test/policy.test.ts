import { describe, expect, it } from "vitest";
import { checkSecretPolicy, type PolicyConfig } from "../src/policy";
import type { RouteDeps, RouteResult } from "../src/routes/shared";
import { PublicKeyCache } from "../src/sealed";
import { TEST_ORG } from "./helpers";

const SECRET_PATH = `/orgs/${TEST_ORG}/actions/secrets/NVIDIA_API_KEY_1`;
const REPOS_PATH = `${SECRET_PATH}/repositories`;

type UpstreamHandler = (url: URL, init?: RequestInit) => Response | Promise<Response>;

function deps(handler: UpstreamHandler): RouteDeps {
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    return handler(new URL(request.url), init);
  }) as typeof fetch;
  return {
    fetchImpl,
    token: "test-installation-token",
    org: TEST_ORG,
    allowlist: new Set(["NVIDIA_API_KEY_1"]),
    publicKeyCache: new PublicKeyCache(),
    publicKeyCacheSeconds: 120,
  };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function secretWith(visibility: string): Response {
  return json({ name: "NVIDIA_API_KEY_1", visibility, created_at: "c", updated_at: "u" });
}

function reposPage(ids: number[], totalCount = ids.length): Response {
  return json({ total_count: totalCount, repositories: ids.map((id) => ({ id, name: `repo-${id}` })) });
}

function errorOf(result: RouteResult): string | null {
  return result.kind === "error" ? result.code : null;
}

async function verdict(handler: UpstreamHandler, policy: PolicyConfig) {
  return checkSecretPolicy(deps(handler), "NVIDIA_API_KEY_1", policy);
}

const ALL: PolicyConfig = { visibility: "all", selectedRepositoryIds: [] };

describe("policy reconciliation before PUT (§8.3)", () => {
  it("passes when the secret does not exist yet (404 -> PUT creates)", async () => {
    const result = await verdict((url) => (url.pathname === SECRET_PATH ? json({}, 404) : json({}, 500)), ALL);
    expect(result).toEqual({ ok: true });
  });

  it("passes when visibility matches", async () => {
    for (const visibility of ["all", "private"] as const) {
      const result = await verdict(() => secretWith(visibility), {
        visibility,
        selectedRepositoryIds: [],
      });
      expect(result).toEqual({ ok: true });
    }
  });

  it("is 409 policy_mismatch when visibility differs", async () => {
    const result = await verdict(() => secretWith("private"), ALL);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
  });

  it("is 409 when the live policy is selected but config is not", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? reposPage([1, 2]) : secretWith("selected")),
      ALL,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
  });

  it("decides the selected-vs-config mismatch before reading repositories (no 502)", async () => {
    const paths: string[] = [];
    const result = await verdict(
      (url) => {
        paths.push(url.pathname);
        return url.pathname === REPOS_PATH ? json({ message: "boom" }, 500) : secretWith("selected");
      },
      ALL,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
    expect(paths).not.toContain(REPOS_PATH);
  });

  it("is 409 when the live policy is not selected but config is", async () => {
    const result = await verdict(() => secretWith("all"), {
      visibility: "selected",
      selectedRepositoryIds: [1],
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
  });

  it("compares selected ids as sets (order and numeric value, not lexicographic)", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? reposPage([10, 2]) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [2, 10] },
    );
    expect(result).toEqual({ ok: true });
  });

  it("reads every page of selected repositories", async () => {
    const firstPage = Array.from({ length: 100 }, (_, i) => i + 1);
    const pages: string[] = [];
    const result = await verdict(
      (url) => {
        if (url.pathname !== REPOS_PATH) return secretWith("selected");
        pages.push(url.searchParams.get("page") ?? "");
        return url.searchParams.get("page") === "1" ? reposPage(firstPage, 101) : reposPage([101], 101);
      },
      { visibility: "selected", selectedRepositoryIds: [...firstPage, 101] },
    );
    expect(result).toEqual({ ok: true });
    expect(pages).toEqual(["1", "2"]);
  });

  it("is 409 when selected ids differ", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? reposPage([1, 2]) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [1] },
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
  });

  it("is 409 policy_mismatch when total_count exceeds 1000", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? reposPage([], 1001) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [1] },
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("policy_mismatch");
  });

  it("is 502 when the repository set is not provably complete (duplicates)", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? reposPage([1, 1], 2) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [1] },
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("upstream_error");
  });

  it("is 502 on an upstream error while listing repositories", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? json({ message: "boom" }, 500) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [1] },
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("upstream_error");
  });

  it("is 502 on a 404 from the repositories subresource", async () => {
    const result = await verdict(
      (url) => (url.pathname === REPOS_PATH ? json({}, 404) : secretWith("selected")),
      { visibility: "selected", selectedRepositoryIds: [1] },
    );
    expect(result.ok).toBe(false);
    if (!result.ok) expect(errorOf(result.result)).toBe("upstream_error");
  });

  it("maps an upstream 429 to 503 upstream_rate_limited with Retry-After", async () => {
    const result = await verdict(
      () => json({}, 429, { "Retry-After": "120" }),
      ALL,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(errorOf(result.result)).toBe("upstream_rate_limited");
      expect(result.result.kind === "error" ? result.result.retryAfter : undefined).toBe(60);
    }
  });

  it("is 502 for a 200 secret body without a valid visibility", async () => {
    for (const body of [{}, { visibility: "public" }, { visibility: 7 }]) {
      const result = await verdict(() => json(body), ALL);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(errorOf(result.result)).toBe("upstream_error");
    }
  });
});
