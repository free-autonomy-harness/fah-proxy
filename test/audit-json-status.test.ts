import { describe, expect, it } from "vitest";
import { handleRequest } from "../src/index";
import type { AuditEvent } from "../src/audit";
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
const VARIABLES_PATH = `${ORG_PATH}/actions/variables`;
const SECRETS_PATH = `${ORG_PATH}/actions/secrets`;

function testEnv() {
  return validEnv({
    ALLOWED_SECRET_NAMES: '["NVIDIA_API_KEY_1"]',
    RATE_LIMITER: createFakeRateLimiter().namespace,
  });
}

async function oneEvent(run: () => Promise<Response>): Promise<{ event: AuditEvent; response: Response }> {
  const lines: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map((arg) => (typeof arg === "string" ? arg : String(arg))).join(" "));
  };
  let response!: Response;
  try {
    response = await run();
  } finally {
    console.log = original;
  }
  expect(lines).toHaveLength(1);
  return { event: JSON.parse(lines[0] as string) as AuditEvent, response };
}

describe("audit upstream_status on invalid JSON bodies (§11.4, §13.2)", () => {
  it("records the upstream 200 when a variable GET body is not valid JSON", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === `${VARIABLES_PATH}/NVIDIA_API_KEY_1`
          ? new Response("{not json", { status: 200 })
          : jsonResponse({ message: "not found" }, 404),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/variables/NVIDIA_API_KEY_1", TEST_TOKEN), testEnv(), {
        fetchImpl: github.fetchImpl,
      }),
    );
    expect(response.status).toBe(502);
    expect(event.reason).toBe("upstream_error");
    expect(event.upstream_status).toBe(200);
  });

  it("records the upstream 200 when a list body is not valid JSON", async () => {
    const github = createGithubFetch({
      upstream: (url) =>
        url.pathname === SECRETS_PATH ? new Response("{not json", { status: 200 }) : jsonResponse({}, 404),
    });
    const { event, response } = await oneEvent(() =>
      handleRequest(bearerRequest("/v1/actions/secrets", TEST_TOKEN), testEnv(), { fetchImpl: github.fetchImpl }),
    );
    expect(response.status).toBe(502);
    expect(event.reason).toBe("upstream_error");
    expect(event.upstream_status).toBe(200);
  });
});
