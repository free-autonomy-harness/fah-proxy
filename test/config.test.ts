import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { parseConfig, parsePemPrivateKey, wrapPkcs1InPkcs8 } from "../src/config";
import { TEST_PKCS1_PEM, TEST_PKCS8_PEM, validEnv } from "./helpers";

const PEM_LABEL = "PRIVATE KEY";

function fakePem(label = PEM_LABEL, body = "AAAA"): string {
  return [`-----BEGIN ${label}-----`, body, `-----END ${label}-----`].join("\n");
}

function expectInvalid(overrides: Parameters<typeof validEnv>[0], field: string): void {
  const parsed = parseConfig(validEnv(overrides));
  expect(parsed.ok).toBe(false);
  if (!parsed.ok) expect(parsed.field).toBe(field);
}

describe("parseConfig: required values and fail-closed rules (§4)", () => {
  it("accepts a complete environment and normalizes the allowlist", () => {
    const parsed = parseConfig(
      validEnv({ ALLOWED_SECRET_NAMES: '["B_KEY","A_KEY","A_KEY"]', SELECTED_REPOSITORY_IDS: "[456, 123, 123]" , SECRET_VISIBILITY: "selected" }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect([...parsed.config.allowedSecretNames]).toEqual(["B_KEY", "A_KEY"]);
    expect(parsed.config.selectedRepositoryIds).toEqual([123, 456]);
    expect(parsed.config.readOnly).toBe(true);
    expect(parsed.config.publicKeyCacheSeconds).toBe(120);
    expect(parsed.config.ownerUserId).toBe(1234567);
  });

  it("accepts an empty allowlist (deny-all, never 'all')", () => {
    const parsed = parseConfig(validEnv({ ALLOWED_SECRET_NAMES: "[]" }));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.config.allowedSecretNames.size).toBe(0);
  });

  it.each([
    [{ GITHUB_ORG: undefined }, "GITHUB_ORG"],
    [{ GITHUB_ORG: "" }, "GITHUB_ORG"],
    [{ GITHUB_ORG: "-bad" }, "GITHUB_ORG"],
    [{ OWNER_USER_ID: undefined }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "abc" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "0" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "-5" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "1.5" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: " 123" }, "OWNER_USER_ID"],
    [{ OWNER_USER_ID: "9007199254740992" }, "OWNER_USER_ID"],
    [{ ALLOWED_ORIGIN: undefined }, "ALLOWED_ORIGIN"],
    [{ ALLOWED_ORIGIN: "" }, "ALLOWED_ORIGIN"],
    [{ ALLOWED_ORIGIN: "http://console.example.com" }, "ALLOWED_ORIGIN"],
    [{ ALLOWED_ORIGIN: "https://console.example.com/" }, "ALLOWED_ORIGIN"],
    [{ ALLOWED_ORIGIN: "https://console.example.com/path" }, "ALLOWED_ORIGIN"],
    [{ ALLOWED_ORIGIN: "https://*.example.com" }, "ALLOWED_ORIGIN"],
    [{ GITHUB_APP_ID: undefined }, "GITHUB_APP_ID"],
    [{ GITHUB_APP_ID: "abc" }, "GITHUB_APP_ID"],
    [{ GITHUB_APP_ID: "0" }, "GITHUB_APP_ID"],
  ])("rejects %j", (overrides, field) => {
    expectInvalid(overrides as Parameters<typeof validEnv>[0], field as string);
  });

  it("accepts the maximum safe owner id", () => {
    const parsed = parseConfig(validEnv({ OWNER_USER_ID: "9007199254740991" }));
    expect(parsed.ok).toBe(true);
  });

  it("only the exact string 'false' enables writes", () => {
    for (const value of [undefined, "", "False", "FALSE", "0", "true"]) {
      const parsed = parseConfig(validEnv(value === undefined ? {} : { PROXY_READ_ONLY: value }));
      expect(parsed.ok).toBe(true);
      if (parsed.ok) expect(parsed.config.readOnly).toBe(true);
    }
    const parsed = parseConfig(validEnv({ PROXY_READ_ONLY: "false" }));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.config.readOnly).toBe(false);
  });

  it.each([
    ['["lowercase"]', "ALLOWED_SECRET_NAMES"],
    ['["A*"]', "ALLOWED_SECRET_NAMES"],
    ['[""]', "ALLOWED_SECRET_NAMES"],
    ['["A-B"]', "ALLOWED_SECRET_NAMES"],
    ['["' + "A".repeat(65) + '"]', "ALLOWED_SECRET_NAMES"],
    ["[1]", "ALLOWED_SECRET_NAMES"],
    ["not json", "ALLOWED_SECRET_NAMES"],
    [JSON.stringify(Array.from({ length: 257 }, (_, i) => `A_${i}`)), "ALLOWED_SECRET_NAMES"],
    [{ ALLOWED_SECRET_NAMES: undefined } as never, "ALLOWED_SECRET_NAMES"],
  ])("rejects allowlist %#", (raw, field) => {
    const overrides = typeof raw === "string" ? { ALLOWED_SECRET_NAMES: raw } : raw;
    expectInvalid(overrides, field);
  });

  it("validates SECRET_VISIBILITY and selected repository ids", () => {
    expectInvalid({ SECRET_VISIBILITY: "bogus" }, "SECRET_VISIBILITY");
    expectInvalid({ SECRET_VISIBILITY: undefined }, "SECRET_VISIBILITY");
    expectInvalid({ SECRET_VISIBILITY: "selected" }, "SELECTED_REPOSITORY_IDS");
    expectInvalid({ SECRET_VISIBILITY: "selected", SELECTED_REPOSITORY_IDS: "[]" }, "SELECTED_REPOSITORY_IDS");
    expectInvalid({ SECRET_VISIBILITY: "all", SELECTED_REPOSITORY_IDS: "[1]" }, "SELECTED_REPOSITORY_IDS");
    expectInvalid({ SELECTED_REPOSITORY_IDS: "[0]" }, "SELECTED_REPOSITORY_IDS");
    expectInvalid({ SELECTED_REPOSITORY_IDS: '["1"]' }, "SELECTED_REPOSITORY_IDS");
    expectInvalid({ SELECTED_REPOSITORY_IDS: "garbage" }, "SELECTED_REPOSITORY_IDS");
  });

  it.each([["121"], ["-1"], ["1.5"], ["abc"], [""]])(
    "rejects PUBLIC_KEY_CACHE_SECONDS=%s instead of clamping",
    (value) => {
      expectInvalid({ PUBLIC_KEY_CACHE_SECONDS: value }, "PUBLIC_KEY_CACHE_SECONDS");
    },
  );

  it("accepts PUBLIC_KEY_CACHE_SECONDS 0..120", () => {
    for (const value of ["0", "1", "120"]) {
      const parsed = parseConfig(validEnv({ PUBLIC_KEY_CACHE_SECONDS: value }));
      expect(parsed.ok).toBe(true);
      if (parsed.ok) expect(parsed.config.publicKeyCacheSeconds).toBe(Number(value));
    }
  });

  it("rejects a missing or short DEPLOYMENT_SALT", () => {
    expectInvalid({ DEPLOYMENT_SALT: undefined }, "DEPLOYMENT_SALT");
    expectInvalid({ DEPLOYMENT_SALT: "" }, "DEPLOYMENT_SALT");
    expectInvalid({ DEPLOYMENT_SALT: "short" }, "DEPLOYMENT_SALT");
    expectInvalid({ DEPLOYMENT_SALT: "x".repeat(31) }, "DEPLOYMENT_SALT");
  });

  it("counts the salt in UTF-8 bytes (32 bytes is enough)", () => {
    const parsed = parseConfig(validEnv({ DEPLOYMENT_SALT: "é".repeat(16) })); // 32 bytes
    expect(parsed.ok).toBe(true);
  });

  it.each([["0"], ["-1"], ["abc"], [""]])("rejects invalid RATE_LIMIT values (%s)", (value) => {
    expectInvalid({ RATE_LIMIT_READ_PER_MIN: value }, "RATE_LIMIT");
  });

  it("rejects a missing or invalid App private key", () => {
    expectInvalid({ GITHUB_APP_PRIVATE_KEY: undefined }, "GITHUB_APP_PRIVATE_KEY");
    expectInvalid({ GITHUB_APP_PRIVATE_KEY: "not a pem" }, "GITHUB_APP_PRIVATE_KEY");
    expectInvalid(
      { GITHUB_APP_PRIVATE_KEY: fakePem() },
      "GITHUB_APP_PRIVATE_KEY",
    );
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" });
    expectInvalid({ GITHUB_APP_PRIVATE_KEY: String(ec) }, "GITHUB_APP_PRIVATE_KEY");
  });
});

describe("parsePemPrivateKey (§7.1)", () => {
  it("accepts PKCS#8", () => {
    const parsed = parsePemPrivateKey(TEST_PKCS8_PEM);
    expect(parsed).not.toBeNull();
    expect(parsed?.format).toBe("pkcs8");
  });

  it("accepts PKCS#1 (GitHub format) and wraps it into PKCS#8", () => {
    const parsed = parsePemPrivateKey(TEST_PKCS1_PEM);
    expect(parsed).not.toBeNull();
    expect(parsed?.format).toBe("pkcs1");
    const header = [0x30, 0x82];
    expect([...parsed!.pkcs8.slice(0, 2)]).toEqual(header);
  });

  it("rejects truncated or corrupted body", () => {
    const lines = TEST_PKCS8_PEM.trim().split("\n");
    const corrupted = [lines[0]!, ...lines.slice(1, -1).map((line) => line.slice(0, -4)), lines.at(-1)!].join("\n");
    expect(parsePemPrivateKey(corrupted)).toBeNull();
  });

  it("rejects mismatched header/footer", () => {
    const text = TEST_PKCS8_PEM.trim().replace(`BEGIN ${PEM_LABEL}`, `BEGIN RSA ${PEM_LABEL}`);
    expect(parsePemPrivateKey(text)).toBeNull();
  });

  it("wrapPkcs1InPkcs8 is deterministic", () => {
    const der = new Uint8Array([1, 2, 3, 4, 5]);
    expect([...wrapPkcs1InPkcs8(der)]).toEqual([...wrapPkcs1InPkcs8(der)]);
  });
});
