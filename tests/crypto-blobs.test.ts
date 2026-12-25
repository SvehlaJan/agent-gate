import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { R2BlobStore, type BlobStore } from "../src/blobs";
import {
  buildAad,
  fromBase64Url,
  generateUuidV7,
  hmacSha256Hex,
  importAesKey,
  openBytes,
  openInboxBody,
  sealBytes,
  sealInboxBody,
  sha256TimingSafeEqual,
  toBase64Url,
} from "../src/crypto";
import type { Env, SealedBodyEnvelope } from "../src/types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function makeKeyBytes(seed = 1): Uint8Array {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = (seed * 31 + i * 7) & 0xff;
  }
  return bytes;
}

describe("base64url", () => {
  it("round-trips empty, short, and multi-chunk binary buffers", () => {
    expect(toBase64Url(new Uint8Array(0))).toBe("");
    expect(fromBase64Url("")).toEqual(new Uint8Array(0));

    const sample = new Uint8Array([0, 1, 62, 63, 250, 251, 255]);
    const encoded = toBase64Url(sample);
    expect(encoded).not.toMatch(/[+/=]/);
    expect(fromBase64Url(encoded)).toEqual(sample);

    // Large buffer (> 64 KB) to ensure no spread stack overflow
    const large = new Uint8Array(128 * 1024);
    for (let i = 0; i < large.length; i++) large[i] = i & 0xff;
    expect(fromBase64Url(toBase64Url(large))).toEqual(large);
  });

  it("rejects malformed base64url strings strictly", () => {
    expect(() => fromBase64Url("abc=")).toThrow();
    expect(() => fromBase64Url("ab+c")).toThrow();
    expect(() => fromBase64Url("ab/c")).toThrow();
    expect(() => fromBase64Url("ab c")).toThrow();
    expect(() => fromBase64Url("a")).toThrow(); // length % 4 === 1
    expect(() => fromBase64Url("abcde")).toThrow(); // length % 4 === 1
  });

  it("rejects non-canonical unused trailing bits in base64url strings", () => {
    // Valid canonical encodings
    expect(fromBase64Url("AA")).toEqual(new Uint8Array([0]));
    expect(fromBase64Url("AQ")).toEqual(new Uint8Array([1]));
    expect(fromBase64Url("AAA")).toEqual(new Uint8Array([0, 0]));
    expect(fromBase64Url("AAE")).toEqual(new Uint8Array([0, 1]));

    // rem === 2: bottom 4 bits must be 0
    expect(() => fromBase64Url("AB")).toThrow();
    expect(() => fromBase64Url("AP")).toThrow();
    expect(() => fromBase64Url("AR")).toThrow();
    expect(() => fromBase64Url("__")).toThrow();

    // rem === 3: bottom 2 bits must be 0
    expect(() => fromBase64Url("AAB")).toThrow();
    expect(() => fromBase64Url("AAC")).toThrow();
    expect(() => fromBase64Url("AAD")).toThrow();
    expect(() => fromBase64Url("AAF")).toThrow();
    expect(() => fromBase64Url("___")).toThrow();
  });
});

describe("generateUuidV7", () => {
  it("produces RFC 9562 v7 format and sorts lexicographically in time order", () => {
    const uuidV7Re =
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

    const t1 = Date.UTC(2026, 0, 1, 0, 0, 0, 0);
    const t2 = Date.UTC(2026, 0, 1, 0, 0, 0, 1);
    const t3 = Date.UTC(2030, 5, 15, 12, 30, 45, 999);

    const u1 = generateUuidV7(t1);
    const u2 = generateUuidV7(t2);
    const u3 = generateUuidV7(t3);
    const uNow = generateUuidV7();

    for (const u of [u1, u2, u3, uNow]) {
      expect(u).toMatch(uuidV7Re);
    }

    expect(u1 < u2).toBe(true);
    expect(u2 < u3).toBe(true);
  });
});

describe("sha256TimingSafeEqual", () => {
  it("returns true for equal strings and Uint8Arrays", async () => {
    expect(await sha256TimingSafeEqual("secret-token", "secret-token")).toBe(
      true,
    );
    expect(await sha256TimingSafeEqual("", "")).toBe(true);
    const bytes = encoder.encode("binary-secret");
    expect(await sha256TimingSafeEqual(bytes, new Uint8Array(bytes))).toBe(
      true,
    );
    expect(await sha256TimingSafeEqual("abc", encoder.encode("abc"))).toBe(
      true,
    );
  });

  it("returns false for unequal inputs of different lengths without throwing", async () => {
    await expect(
      sha256TimingSafeEqual("short", "a-much-longer-token-value"),
    ).resolves.toBe(false);
    await expect(sha256TimingSafeEqual("", "non-empty")).resolves.toBe(false);
    await expect(
      sha256TimingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])),
    ).resolves.toBe(false);
  });

  it("returns false for same-length mismatches", async () => {
    expect(await sha256TimingSafeEqual("token-a", "token-b")).toBe(false);
    expect(
      await sha256TimingSafeEqual(
        new Uint8Array([1, 2, 3]),
        new Uint8Array([1, 2, 4]),
      ),
    ).toBe(false);
  });
});

describe("hmacSha256Hex", () => {
  it("computes deterministic lowercase 64-char hex HMAC-SHA256", async () => {
    const mac = await hmacSha256Hex("key", "The quick brown fox jumps over the lazy dog");
    expect(mac).toBe(
      "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
    );
    expect(mac).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("buildAad", () => {
  it("formats canonical UTF-8 AAD per docs/ARCHITECTURE.md §5.1", () => {
    expect(
      decoder.decode(
        buildAad({
          alg: "A256GCM",
          id: "01950000-0000-7000-8000-000000000001",
          collection: "inbox",
          part: "body",
        }),
      ),
    ).toBe(
      "v=1|alg=A256GCM|id=01950000-0000-7000-8000-000000000001|collection=inbox|part=body",
    );

    expect(
      decoder.decode(
        buildAad({
          alg: "RSA-OAEP-256+A256GCM",
          id: "item-42",
          collection: "vault",
          part: "att:0",
        }),
      ),
    ).toBe("v=1|alg=RSA-OAEP-256+A256GCM|id=item-42|collection=vault|part=att:0");
  });
});

describe("AES-GCM sealing & envelopes", () => {
  it("round-trips sealInboxBody / openInboxBody with fresh 12-byte IVs", async () => {
    const key = await importAesKey(makeKeyBytes(1), ["encrypt", "decrypt"]);
    const itemId = generateUuidV7();
    const json = JSON.stringify({ subject: "hello", text: "world" });

    const env1 = await sealInboxBody(key, itemId, json);
    const env2 = await sealInboxBody(key, itemId, json);

    expect(env1.v).toBe(1);
    expect(env1.alg).toBe("A256GCM");
    expect(fromBase64Url(env1.body.iv).byteLength).toBe(12);
    expect(env1.body.iv).not.toBe(env2.body.iv);

    expect(await openInboxBody(key, itemId, env1)).toBe(json);
    expect(await openInboxBody(key, itemId, env2)).toBe(json);
  });

  it("rejects tampered ciphertext, wrong key, wrong itemId, collection, or part AAD", async () => {
    const key = await importAesKey(makeKeyBytes(2), ["encrypt", "decrypt"]);
    const otherKey = await importAesKey(makeKeyBytes(3), ["encrypt", "decrypt"]);
    const itemId = generateUuidV7();
    const envelope = await sealInboxBody(key, itemId, '{"ok":true}');

    // Tampered 1 byte in ciphertext
    const ct = fromBase64Url(envelope.body.ct);
    ct[0] ^= 0xff;
    const tampered: SealedBodyEnvelope = {
      ...envelope,
      body: { ...envelope.body, ct: toBase64Url(ct) },
    };
    await expect(openInboxBody(key, itemId, tampered)).rejects.toThrow();

    // Wrong key
    await expect(openInboxBody(otherKey, itemId, envelope)).rejects.toThrow();

    // Wrong itemId
    await expect(
      openInboxBody(key, generateUuidV7(), envelope),
    ).rejects.toThrow();

    // Flipping collection or part in AAD
    const rawIv = fromBase64Url(envelope.body.iv);
    const rawCt = fromBase64Url(envelope.body.ct);
    const wrongCollectionAad = buildAad({
      alg: "A256GCM",
      id: itemId,
      collection: "vault",
      part: "body",
    });
    const wrongPartAad = buildAad({
      alg: "A256GCM",
      id: itemId,
      collection: "inbox",
      part: "summary",
    });
    await expect(
      openBytes(key, rawIv, rawCt, wrongCollectionAad),
    ).rejects.toThrow();
    await expect(openBytes(key, rawIv, rawCt, wrongPartAad)).rejects.toThrow();
  });

  it("openInboxBody rejects invalid envelope version, alg, or IV length", async () => {
    const key = await importAesKey(makeKeyBytes(4), ["encrypt", "decrypt"]);
    const itemId = generateUuidV7();
    const valid = await sealInboxBody(key, itemId, '{"a":1}');

    await expect(
      openInboxBody(key, itemId, { ...valid, v: 2 } as unknown as SealedBodyEnvelope),
    ).rejects.toThrow();

    await expect(
      openInboxBody(key, itemId, { ...valid, alg: "RSA-OAEP-256+A256GCM" }),
    ).rejects.toThrow();

    await expect(
      openInboxBody(key, itemId, {
        ...valid,
        body: { ...valid.body, iv: toBase64Url(new Uint8Array(16)) },
      }),
    ).rejects.toThrow();
  });

  it("round-trips attachment blob with part att:0 and rejects att:1 or wrong itemId", async () => {
    const key = await importAesKey(makeKeyBytes(5), ["encrypt", "decrypt"]);
    const itemId = generateUuidV7();
    const data = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);

    const aad0 = buildAad({
      alg: "A256GCM",
      id: itemId,
      collection: "inbox",
      part: "att:0",
    });
    const aad1 = buildAad({
      alg: "A256GCM",
      id: itemId,
      collection: "inbox",
      part: "att:1",
    });
    const aadWrongId = buildAad({
      alg: "A256GCM",
      id: generateUuidV7(),
      collection: "inbox",
      part: "att:0",
    });

    const { iv, ciphertext } = await sealBytes(key, data, aad0);
    expect(iv.byteLength).toBe(12);
    expect(await openBytes(key, iv, ciphertext, aad0)).toEqual(data);
    await expect(openBytes(key, iv, ciphertext, aad1)).rejects.toThrow();
    await expect(openBytes(key, iv, ciphertext, aadWrongId)).rejects.toThrow();
  });

  it("rejects non-32-byte keys in importAesKey", async () => {
    await expect(
      importAesKey(new Uint8Array(16), ["encrypt", "decrypt"]),
    ).rejects.toThrow();
  });
});

describe("R2BlobStore", () => {
  it("round-trips put → get → delete → get(null) and deletes missing keys cleanly", async () => {
    const store: BlobStore = new R2BlobStore((env as unknown as Env).BLOBS);
    const key = `inbox/${generateUuidV7()}/0`;
    const payload = new Uint8Array([0, 1, 2, 127, 128, 254, 255]);

    expect(await store.get(key)).toBeNull();

    await store.put(key, payload);
    const retrieved = await store.get(key);
    expect(retrieved).toBeInstanceOf(Uint8Array);
    expect(retrieved).toEqual(payload);

    await store.delete(key);
    expect(await store.get(key)).toBeNull();

    // Deleting a nonexistent key succeeds without throwing
    await expect(
      store.delete(`inbox/${generateUuidV7()}/999`),
    ).resolves.toBeUndefined();
  });

  it("deletes multiple keys with deleteMany and tolerates empty lists", async () => {
    const store: BlobStore = new R2BlobStore((env as unknown as Env).BLOBS);
    await expect(store.deleteMany([])).resolves.toBeUndefined();

    const baseId = generateUuidV7();
    const k0 = `inbox/${baseId}/0`;
    const k1 = `inbox/${baseId}/1`;
    await store.put(k0, new Uint8Array([1, 2, 3]));
    await store.put(k1, new Uint8Array([4, 5, 6]));

    await store.deleteMany([k0, k1, `inbox/${baseId}/missing`]);
    expect(await store.get(k0)).toBeNull();
    expect(await store.get(k1)).toBeNull();
  });
});
