import { beforeEach } from "vitest";
import { resetPublicKeyCache } from "../src/sealed";

beforeEach(() => {
  resetPublicKeyCache();
});
