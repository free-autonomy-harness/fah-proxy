// Small fixture helpers for the bounded auth/App fetch tests.

export {
  TEST_ORG,
  bearerRequest,
  createFakeRateLimiter,
  createGithubFetch,
  jsonResponse,
  validEnv,
  validConfig,
} from "./helpers";

import { generateKeyPairSync } from "node:crypto";
import { parsePemPrivateKey } from "../src/config";
import { createAppJwtProvider, type AppJwtProvider } from "../src/github-app";

/** One throwaway App key pair for the limits tests; never committed material. */
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = String(privateKey.export({ type: "pkcs8", format: "pem" }));

export function createAppJwtForTest(now?: () => number): AppJwtProvider {
  const parsed = parsePemPrivateKey(PEM);
  if (parsed === null) throw new Error("fixture key did not parse");
  return createAppJwtProvider({
    appId: "123456",
    privateKeyPkcs8: parsed.pkcs8,
    ...(now !== undefined ? { now } : {}),
  });
}
