import { beforeEach } from "vitest";
import { resetPublicKeyCache } from "../src/sealed";
import { resetAppCredentialStore } from "../src/app-credentials";

beforeEach(() => {
  resetPublicKeyCache();
  resetAppCredentialStore();
});
