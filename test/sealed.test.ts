import { describe, expect, it } from "vitest";
import {
  PUBLIC_KEY_CACHE_MAX_SECONDS,
  PublicKeyCache,
  SEALED_BOX_MAX_PLAINTEXT_BYTES,
  SEALED_BOX_OVERHEAD_BYTES,
  hasDuplicateKeysOrExcessDepth,
  parseSealedPayload,
  strictBase64Bytes,
  validatePublicKeyBody,
  type PublicKey,
} from "../src/sealed";

const KEY_ID = "568250167242205012";

function bytes(length: number, fill = 7): Uint8Array {
  return new Uint8Array(length).fill(fill);
}

function b64(value: Uint8Array): string {
  return btoa(String.fromCharCode(...value));
}

function sealedJson(encryptedValue: string, keyId: unknown = KEY_ID): string {
  return JSON.stringify({ encrypted_value: encryptedValue, key_id: keyId });
}

describe("strict base64 (§9.4 steps 1-4)", () => {
  it("accepts canonical standard base64", () => {
    expect(strictBase64Bytes(b64(bytes(48)))).not.toBeNull();
  });

  it.each([
    ["url-safe alphabet", b64(bytes(48, 0xfb)).replace(/\+/gu, "-").replace(/\//gu, "_")],
    ["missing padding", "AAAAA"],
    ["length % 4", "AAAAA==="],
    ["non-canonical padding", "AB=="],
    ["garbage", "not base64!"],
    ["empty", ""],
    ["non-string", 123],
  ])("rejects %s", (_label, value) => {
    expect(strictBase64Bytes(value)).toBeNull();
  });
});

describe("duplicate-key / depth scanner (§9.4)", () => {
  it("accepts a flat object", () => {
    expect(hasDuplicateKeysOrExcessDepth('{"a":"b","c":"d"}')).toBe(false);
  });

  it("accepts depth 2 but rejects depth 3", () => {
    expect(hasDuplicateKeysOrExcessDepth('{"a":{"b":1}}')).toBe(false);
    expect(hasDuplicateKeysOrExcessDepth('{"a":{"b":{"c":1}}}')).toBe(true);
  });

  it("detects duplicates at the same level only", () => {
    expect(hasDuplicateKeysOrExcessDepth('{"a":1,"a":2}')).toBe(true);
    expect(hasDuplicateKeysOrExcessDepth('{"a":{"x":1},"b":{"x":2}}')).toBe(false);
    expect(hasDuplicateKeysOrExcessDepth('{"a":{"x":1,"x":2}}')).toBe(true);
  });

  it("detects duplicates inside arrays of objects", () => {
    expect(hasDuplicateKeysOrExcessDepth('{"a":[{"x":1,"x":2}]}')).toBe(true);
  });

  it("ignores escaped quotes and braces inside strings", () => {
    expect(hasDuplicateKeysOrExcessDepth('{"a":"quote \\" and { brace","b":"}"}')).toBe(false);
  });
});

describe("sealed payload (§9.4)", () => {
  it("accepts a well-formed payload and keeps key_id a string", () => {
    const result = parseSealedPayload(sealedJson(b64(bytes(48))));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.payload.keyId).toBe(KEY_ID);
      expect(typeof result.payload.keyId).toBe("string");
    }
  });

  it("accepts the minimum and maximum ciphertext lengths", () => {
    expect(parseSealedPayload(sealedJson(b64(bytes(SEALED_BOX_OVERHEAD_BYTES)))).ok).toBe(true);
    expect(
      parseSealedPayload(sealedJson(b64(bytes(SEALED_BOX_OVERHEAD_BYTES + SEALED_BOX_MAX_PLAINTEXT_BYTES)))).ok,
    ).toBe(true);
  });

  it("rejects a ciphertext that is too short or too long", () => {
    expect(parseSealedPayload(sealedJson(b64(bytes(SEALED_BOX_OVERHEAD_BYTES - 1)))).ok).toBe(false);
    expect(
      parseSealedPayload(sealedJson(b64(bytes(SEALED_BOX_OVERHEAD_BYTES + SEALED_BOX_MAX_PLAINTEXT_BYTES + 1)))).ok,
    ).toBe(false);
  });

  it.each(["value", "secret", "plaintext", "name", "visibility", "unknown"])(
    "rejects the field %s",
    (field) => {
      const text = JSON.stringify({ encrypted_value: b64(bytes(48)), key_id: KEY_ID, [field]: "x" });
      expect(parseSealedPayload(text).ok).toBe(false);
    },
  );

  it("rejects missing fields and non-object bodies", () => {
    expect(parseSealedPayload(JSON.stringify({ encrypted_value: b64(bytes(48)) })).ok).toBe(false);
    expect(parseSealedPayload(JSON.stringify({ key_id: KEY_ID })).ok).toBe(false);
    expect(parseSealedPayload("[]").ok).toBe(false);
    expect(parseSealedPayload("null").ok).toBe(false);
    expect(parseSealedPayload("{not json").ok).toBe(false);
    expect(parseSealedPayload("").ok).toBe(false);
  });

  it("rejects a duplicate JSON key (JSON.parse would silently keep the last)", () => {
    const good = b64(bytes(48));
    const text = `{"encrypted_value":"${good}","key_id":"${KEY_ID}","key_id":"1"}`;
    expect(parseSealedPayload(text).ok).toBe(false);
  });

  it.each([123, "", "has-dash", "a".repeat(65), null])("rejects key_id %s", (keyId) => {
    expect(parseSealedPayload(sealedJson(b64(bytes(48)), keyId)).ok).toBe(false);
  });

  it("rejects another non-canonical encrypted_value", () => {
    // 49 bytes encode with "==" padding; dropping it breaks length % 4.
    const padded = b64(bytes(49));
    expect(padded.endsWith("==")).toBe(true);
    expect(parseSealedPayload(sealedJson(padded.replace(/=$/u, ""))).ok).toBe(false);
  });
});

describe("upstream public key validation (§9.2)", () => {
  const key = b64(bytes(32));

  it("accepts a numeric key_id and keeps it as a string", () => {
    const parsed = validatePublicKeyBody({ key_id: KEY_ID, key });
    expect(parsed).toEqual({ keyId: KEY_ID, key });
    expect(typeof parsed?.keyId).toBe("string");
  });

  it.each(["abc", "12ab", "", "1".repeat(65), 123, null])("rejects key_id %s", (keyId) => {
    expect(validatePublicKeyBody({ key_id: keyId, key })).toBeNull();
  });

  it("rejects a key that is not 32 canonical base64 bytes", () => {
    expect(validatePublicKeyBody({ key_id: KEY_ID, key: b64(bytes(16)) })).toBeNull();
    expect(validatePublicKeyBody({ key_id: KEY_ID, key: b64(bytes(33)) })).toBeNull();
    expect(validatePublicKeyBody({ key_id: KEY_ID, key: "not base64!" })).toBeNull();
    expect(validatePublicKeyBody({ key_id: KEY_ID, key: undefined })).toBeNull();
  });

  it("rejects non-object bodies", () => {
    expect(validatePublicKeyBody(null)).toBeNull();
    expect(validatePublicKeyBody([])).toBeNull();
    expect(validatePublicKeyBody("key")).toBeNull();
  });
});

describe("public key cache (§9.3)", () => {
  const keyA: PublicKey = { keyId: "1", key: b64(bytes(32, 1)) };
  const keyB: PublicKey = { keyId: "2", key: b64(bytes(32, 2)) };

  function setup(start = 1_000_000): {
    cache: PublicKeyCache;
    advance(ms: number): void;
    calls: () => number;
    fetcher: (key?: PublicKey) => () => Promise<PublicKey>;
  } {
    let now = start;
    const cache = new PublicKeyCache(() => now);
    let calls = 0;
    let next: PublicKey = keyA;
    return {
      cache,
      advance(ms) {
        now += ms;
      },
      calls: () => calls,
      fetcher: (key?: PublicKey) => async () => {
        calls += 1;
        if (key !== undefined) next = key;
        return next;
      },
    };
  }

  it("serves a cached key inside the TTL and refetches at exactly 120s", async () => {
    const { cache, advance, calls, fetcher } = setup();
    await cache.get(120, fetcher(keyA));
    advance(119_999);
    await cache.get(120, fetcher(keyA));
    expect(calls()).toBe(1);
    advance(1); // exactly 120s old
    await cache.get(120, fetcher(keyA));
    expect(calls()).toBe(2);
  });

  it("never serves a key older than 120s even for a larger configured TTL", async () => {
    const { cache, advance, calls, fetcher } = setup();
    await cache.get(999, fetcher(keyA));
    advance(PUBLIC_KEY_CACHE_MAX_SECONDS * 1000);
    await cache.get(999, fetcher(keyA));
    expect(calls()).toBe(2);
  });

  it("with TTL 0 always refetches", async () => {
    const { cache, calls, fetcher } = setup();
    await cache.get(0, fetcher(keyA));
    await cache.get(0, fetcher(keyA));
    expect(calls()).toBe(2);
  });

  it("refresh always fetches and replaces the cached key (rotation)", async () => {
    const { cache, calls, fetcher } = setup();
    await cache.get(120, fetcher(keyA));
    expect(cache.peek()).toEqual(keyA);
    const rotated = await cache.refresh(fetcher(keyB));
    expect(rotated).toEqual(keyB);
    expect(cache.peek()).toEqual(keyB);
    expect(calls()).toBe(2);
    expect(await cache.get(120, fetcher())).toEqual(keyB);
    expect(calls()).toBe(2);
  });

  it("invalidates the entry when a fetch fails", async () => {
    const { cache, fetcher } = setup();
    await cache.get(120, fetcher(keyA));
    await expect(
      cache.refresh(async () => {
        throw new Error("upstream down");
      }),
    ).rejects.toThrow("upstream down");
    expect(cache.peek()).toBeNull();
  });
});

describe("real sealed box roundtrip with a test keypair (§9.1)", () => {
  it("accepts a libsodium crypto_box_seal ciphertext and it decrypts back", async () => {
    // The package is CJS: under Vite the API sits on the namespace default.
    const sodiumModule = await import("libsodium-wrappers");
    const sodium =
      (sodiumModule as unknown as { default?: typeof sodiumModule }).default ?? sodiumModule;
    await sodium.ready;
    const keypair = sodium.crypto_box_keypair();
    const plaintext = sodium.from_string("PROXY_SMOKE_1=not-a-real-secret");
    const ciphertext = sodium.crypto_box_seal(plaintext, keypair.publicKey);

    // The browser's encoding: standard base64, ORIGINAL variant.
    const encryptedValue = sodium.to_base64(ciphertext, sodium.base64_variants.ORIGINAL);
    const result = parseSealedPayload(sealedJson(encryptedValue));
    expect(result.ok).toBe(true);

    const decrypted = sodium.crypto_box_seal_open(
      sodium.from_base64(encryptedValue, sodium.base64_variants.ORIGINAL),
      keypair.publicKey,
      keypair.privateKey,
    );
    expect(sodium.to_string(decrypted)).toBe("PROXY_SMOKE_1=not-a-real-secret");

    // The URL-safe alphabet is rejected. The replacement is forced: a random
    // ciphertext may contain no "+" or "/" at all, which made the plain
    // URLSAFE variant flaky (it can be byte-identical to ORIGINAL).
    for (const urlSafeChar of ["-", "_"]) {
      const urlSafe = `${encryptedValue.slice(0, 4)}${urlSafeChar}${encryptedValue.slice(5)}`;
      expect(urlSafe).not.toBe(encryptedValue);
      expect(parseSealedPayload(sealedJson(urlSafe)).ok).toBe(false);
    }
  });
});
