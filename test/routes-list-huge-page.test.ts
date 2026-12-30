import { describe, expect, it } from "vitest";
import type { Env } from "../src/config";
import { handleRequest } from "../src/index";
import { UPSTREAM_LIST_MAX_ITEMS } from "../src/routes/shared";
import {
  TEST_ORG,
  TEST_TOKEN,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
} from "./helpers";

const ORG_PATH = `/orgs/${TEST_ORG}`;
const VARIABLES_API = `${ORG_PATH}/actions/variables`;
const SECRETS_API = `${ORG_PATH}/actions/secrets`;
const VARIABLES_ROUTE = "/v1/actions/variables";
const SECRETS_ROUTE = "/v1/actions/secrets";

function listEnv(): Env {
  return validEnv({
    ALLOWED_SECRET_NAMES: '["NVIDIA_API_KEY_1"]',
    RATE_LIMITER: createFakeRateLimiter().namespace,
  });
}

/**
 * A single page that fits in the 1 MiB upstream cap but carries more array
 * elements than the JS argument limit: spreading it (`items.push(...page)`)
 * threw RangeError -> 500 internal_error instead of the documented
 * 502 list_truncated. Arrays in the page are sliced before the spread.
 */
function hugePage(field: string): string {
  const filler = Array.from({ length: 200_000 }, () => "0").join(",");
  return `{"total_count":1,"${field}":[${filler}]}`;
}

describe("list routes: one oversized upstream page (§6.4)", () => {
  it.each([
    ["variables", VARIABLES_ROUTE, VARIABLES_API],
    ["secrets", SECRETS_ROUTE, SECRETS_API],
  ] as const)("answers 502 list_truncated, never 500, for a huge %s page", async (field, route, api) => {
    const body = hugePage(field);
    expect(body.length).toBeLessThan(1024 * 1024);
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === api
          ? new Response(body, { status: 200, headers: { "Content-Type": "application/json" } })
          : jsonResponse({}, 404),
    });
    const captured: string[] = [];
    const original = console.log;
    console.log = (...args: unknown[]) => {
      captured.push(args.map((arg) => String(arg)).join(" "));
    };
    let response!: Response;
    try {
      response = await handleRequest(bearerRequest(route, TEST_TOKEN), listEnv(), { fetchImpl: github.fetchImpl });
    } finally {
      console.log = original;
    }
    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({ error: "upstream_error" });
    expect(captured).toHaveLength(1);
    expect(JSON.parse(captured[0] as string)).toMatchObject({
      http_status: 502,
      reason: "list_truncated",
      upstream_status: 200,
    });
  });

  it("still accepts exactly the 1000-item cap in one page", async () => {
    const items = Array.from({ length: UPSTREAM_LIST_MAX_ITEMS }, (_, i) => ({
      name: "NVIDIA_API_KEY_1",
      created_at: String(i),
      updated_at: String(i),
    }));
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === VARIABLES_API
          ? jsonResponse({ total_count: UPSTREAM_LIST_MAX_ITEMS, variables: items })
          : jsonResponse({}, 404),
    });
    const response = await handleRequest(bearerRequest(VARIABLES_ROUTE, TEST_TOKEN), listEnv(), {
      fetchImpl: github.fetchImpl,
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      variables: [{ name: "NVIDIA_API_KEY_1", created_at: "0", updated_at: "0" }],
      count: 1,
    });
  });
});
