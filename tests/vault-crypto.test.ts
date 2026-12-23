import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { LIMITS } from "../src/config";
import {
  buildAad,
  fromBase64Url,
  importAesKey,
  importVaultPublicKey,
  openBytes,
  openVaultBody,
  openVaultSummary,
  sealBytes,
  sealVaultBody,
  sealVaultSummary,
  sha256Base64Url,
  signSessionToken,
  toBase64Url,
  validateSetupPayload,
  verifySessionToken,
  wrapItemKey,
} from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import type { Env, KdfParams, WrappedPrivateKeyEnvelope } from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();

async function makeRsaKeyPair(modulusLength: 1024 | 2048 = 2048) {
  return (await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  )) as CryptoKeyPair;
}

async function makeValidSetupPayload() {
  const kp = await makeRsaKeyPair(2048);
  const fullPub = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const publicKeyJwk: JsonWebKey = {
    kty: fullPub.kty,
    alg: "RSA-OAEP-256",
    n: fullPub.n,
    e: fullPub.e,
  };
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const authKey = new Uint8Array(32);
  crypto.getRandomValues(authKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const wrappedKey = new Uint8Array(64);
  crypto.getRandomValues(wrappedKey);

  const kdfParams: KdfParams = {
    v: 1,
    alg: "PBKDF2-SHA256",
    salt: toBase64Url(salt),
    iterations: LIMITS.PBKDF2_ITERATIONS,
  };
  const wrappedPrivateKey: WrappedPrivateKeyEnvelope = {
    v: 1,
    alg: "A256GCM",
    format: "pkcs8",
    iv: toBase64Url(iv),
    wrappedKey: toBase64Url(wrappedKey),
  };

  return {
    kp,
    payload: {
      public_key_jwk: publicKeyJwk,
      kdf_params_json: kdfParams,
      authKey: toBase64Url(authKey),
      wrapped_private_key_json: wrappedPrivateKey,
    },
  };
}

describe("Vault envelope crypto & AAD", () => {
  it("round-trips vault summary, body, and attachment blob with strict AAD binding", async () => {
    const kp = await makeRsaKeyPair(2048);
    const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
    const pub = await importVaultPublicKey({
      kty: "RSA",
      alg: "RSA-OAEP-256",
      n: pubJwk.n,
      e: pubJwk.e,
    });

    const rawItemKey = new Uint8Array(32);
    crypto.getRandomValues(rawItemKey);
    const itemKeyEnc = await importAesKey(rawItemKey, ["encrypt"]);
    const wrappedB64 = await wrapItemKey(pub, rawItemKey);

    // Unwrap with RSA private key (mirrors browser)
    const unwrappedBytes = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        kp.privateKey,
        fromBase64Url(wrappedB64),
      ),
    );
    expect(unwrappedBytes).toEqual(rawItemKey);
    const itemKeyDec = await importAesKey(unwrappedBytes, ["decrypt"]);

    const summaryEnv = await sealVaultSummary(
      itemKeyEnc,
      "item-1",
      wrappedB64,
      JSON.stringify({ subject: "Tax Notice" }),
    );
    const bodyEnv = await sealVaultBody(
      itemKeyEnc,
      "item-1",
      JSON.stringify({ text: "Sensitive body" }),
    );
    const attAad = buildAad({
      alg: "RSA-OAEP-256+A256GCM",
      id: "item-1",
      collection: "vault",
      part: "att:0",
    });
    const attPlain = encoder.encode("%PDF-1.7 test");
    const attSealed = await sealBytes(itemKeyEnc, attPlain, attAad);

    expect(JSON.parse(await openVaultSummary(itemKeyDec, "item-1", summaryEnv))).toEqual({
      subject: "Tax Notice",
    });
    expect(JSON.parse(await openVaultBody(itemKeyDec, "item-1", bodyEnv))).toEqual({
      text: "Sensitive body",
    });
    expect(await openBytes(itemKeyDec, attSealed.iv, attSealed.ciphertext, attAad)).toEqual(
      attPlain,
    );

    // Tamper checks: swapping id, collection, part, or alg must fail GCM verification.
    await expect(openVaultSummary(itemKeyDec, "item-2", summaryEnv)).rejects.toThrow();
    await expect(openVaultBody(itemKeyDec, "item-2", bodyEnv)).rejects.toThrow();
    await expect(
      openBytes(
        itemKeyDec,
        attSealed.iv,
        attSealed.ciphertext,
        buildAad({
          alg: "RSA-OAEP-256+A256GCM",
          id: "item-1",
          collection: "vault",
          part: "att:1",
        }),
      ),
    ).rejects.toThrow();
    await expect(
      openBytes(
        itemKeyDec,
        attSealed.iv,
        attSealed.ciphertext,
        buildAad({
          alg: "RSA-OAEP-256+A256GCM",
          id: "item-1",
          collection: "inbox",
          part: "att:0",
        }),
      ),
    ).rejects.toThrow();
    await expect(
      openBytes(
        itemKeyDec,
        attSealed.iv,
        attSealed.ciphertext,
        buildAad({
          alg: "A256GCM",
          id: "item-1",
          collection: "vault",
          part: "att:0",
        }),
      ),
    ).rejects.toThrow();
  });
});

describe("validateSetupPayload (§5.2)", () => {
  it("accepts a valid RSA-OAEP-2048 setup payload and normalizes JWK", async () => {
    const { payload } = await makeValidSetupPayload();
    const res = await validateSetupPayload({
      ...payload,
      public_key_jwk: {
        ...payload.public_key_jwk,
        key_ops: ["encrypt"],
        ext: true,
      },
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.publicKeyJwk).toEqual({
      kty: "RSA",
      alg: "RSA-OAEP-256",
      n: payload.public_key_jwk.n,
      e: payload.public_key_jwk.e,
    });
    expect(res.kdfParams.iterations).toBe(600_000);
    expect(res.authKeyBytes.byteLength).toBe(32);
  });

  it("rejects private JWK fields (d, p, q, dp, dq, qi, oth)", async () => {
    const { payload } = await makeValidSetupPayload();
    for (const field of ["d", "p", "q", "dp", "dq", "qi", "oth"]) {
      const res = await validateSetupPayload({
        ...payload,
        public_key_jwk: { ...payload.public_key_jwk, [field]: "AAAA" },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.errorCode).toBe("jwk_private_field");
    }
  });

  it("rejects wrong kty, wrong alg, 1024-bit modulus, and bad key_ops", async () => {
    const { payload } = await makeValidSetupPayload();

    const badKty = await validateSetupPayload({
      ...payload,
      public_key_jwk: { ...payload.public_key_jwk, kty: "EC" },
    });
    expect(badKty.ok).toBe(false);
    if (!badKty.ok) expect(badKty.errorCode).toBe("jwk_bad_kty");

    const badAlg = await validateSetupPayload({
      ...payload,
      public_key_jwk: { ...payload.public_key_jwk, alg: "RSA-OAEP" },
    });
    expect(badAlg.ok).toBe(false);
    if (!badAlg.ok) expect(badAlg.errorCode).toBe("jwk_bad_alg");

    const kp1024 = await makeRsaKeyPair(1024);
    const jwk1024 = (await crypto.subtle.exportKey("jwk", kp1024.publicKey)) as JsonWebKey;
    const badMod = await validateSetupPayload({
      ...payload,
      public_key_jwk: { kty: "RSA", alg: "RSA-OAEP-256", n: jwk1024.n, e: jwk1024.e },
    });
    expect(badMod.ok).toBe(false);
    if (!badMod.ok) expect(badMod.errorCode).toBe("jwk_bad_modulus");

    const badOps = await validateSetupPayload({
      ...payload,
      public_key_jwk: { ...payload.public_key_jwk, key_ops: ["decrypt"] },
    });
    expect(badOps.ok).toBe(false);
    if (!badOps.ok) expect(badOps.errorCode).toBe("jwk_bad_key_ops");
  });

  it("rejects weak KDF params, bad authKey, and bad wrapped_private_key_json", async () => {
    const { payload } = await makeValidSetupPayload();

    const lowIter = await validateSetupPayload({
      ...payload,
      kdf_params_json: { ...payload.kdf_params_json, iterations: 599_999 },
    });
    expect(lowIter.ok).toBe(false);
    if (!lowIter.ok) expect(lowIter.errorCode).toBe("kdf_bad_iterations");

    const shortSalt = await validateSetupPayload({
      ...payload,
      kdf_params_json: { ...payload.kdf_params_json, salt: toBase64Url(new Uint8Array(15)) },
    });
    expect(shortSalt.ok).toBe(false);
    if (!shortSalt.ok) expect(shortSalt.errorCode).toBe("kdf_bad_salt");

    const badAuth = await validateSetupPayload({
      ...payload,
      authKey: toBase64Url(new Uint8Array(16)),
    });
    expect(badAuth.ok).toBe(false);
    if (!badAuth.ok) expect(badAuth.errorCode).toBe("invalid_auth_key");

    const badWrap = await validateSetupPayload({
      ...payload,
      wrapped_private_key_json: { ...payload.wrapped_private_key_json, format: "jwk" },
    });
    expect(badWrap.ok).toBe(false);
    if (!badWrap.ok) expect(badWrap.errorCode).toBe("invalid_wrapped_key");
  });
});

describe("Session tokens (§5.3)", () => {
  const secret = "unit-test-session-secret-0123456789";

  it("verifies valid tokens and rejects tampered, expired, or malformed tokens", async () => {
    const now = 1_700_000_000_000;
    const exp = now + 600_000;
    const token = await signSessionToken(secret, exp);

    expect(await verifySessionToken(secret, token, now)).toEqual({
      ok: true,
      expMs: exp,
    });
    expect(await verifySessionToken(secret, token, exp)).toEqual({ ok: false });
    expect(await verifySessionToken("wrong-secret", token, now)).toEqual({
      ok: false,
    });

    const [expPart, macPart] = token.split(".");
    const tamperedExp = `${toBase64Url(encoder.encode(String(exp + 1000)))}.${macPart}`;
    expect(await verifySessionToken(secret, tamperedExp, now)).toEqual({
      ok: false,
    });

    const tamperedMac = `${expPart}.${macPart.slice(0, -1)}${macPart.endsWith("A") ? "B" : "A"}`;
    expect(await verifySessionToken(secret, tamperedMac, now)).toEqual({
      ok: false,
    });
    expect(await verifySessionToken(secret, "not-a-token", now)).toEqual({
      ok: false,
    });
    expect(await verifySessionToken(secret, `${expPart}.${macPart}.extra`, now)).toEqual({
      ok: false,
    });
  });
});

describe("GateDO setup state & auth rate limiter", () => {
  function freshStub(name: string): DurableObjectStub<GateDO> {
    return typedEnv.GATE_DO.get(typedEnv.GATE_DO.idFromName(name)) as DurableObjectStub<GateDO>;
  }

  it("stores setup atomically once and rejects duplicate setup", async () => {
    const stub = freshStub("setup-once-test");
    expect(await stub.isSetupCompleted()).toBe(false);
    expect(await stub.getVaultPublicKeyJwk()).toBeNull();
    expect(await stub.getKdfParams()).toBeNull();
    expect(await stub.getAuthConfig()).toBeNull();

    const { payload } = await makeValidSetupPayload();
    const validated = await validateSetupPayload(payload);
    if (!validated.ok) throw new Error("Expected valid setup payload");
    const authKeyHash = await sha256Base64Url(validated.authKeyBytes);

    const first = await stub.completeSetup({
      publicKeyJwk: validated.publicKeyJwk,
      kdfParams: validated.kdfParams,
      authKeyHash,
      wrappedPrivateKey: validated.wrappedPrivateKey,
    });
    expect(first).toEqual({ ok: true });
    expect(await stub.isSetupCompleted()).toBe(true);
    expect(await stub.getVaultPublicKeyJwk()).toEqual(validated.publicKeyJwk);
    expect(await stub.getKdfParams()).toEqual(validated.kdfParams);
    expect(await stub.getAuthConfig()).toEqual({
      authKeyHash,
      wrappedPrivateKey: validated.wrappedPrivateKey,
    });

    const second = await stub.completeSetup({
      publicKeyJwk: validated.publicKeyJwk,
      kdfParams: validated.kdfParams,
      authKeyHash: "different",
      wrappedPrivateKey: validated.wrappedPrivateKey,
    });
    expect(second).toEqual({ ok: false, errorCode: "already_setup" });

    // Confirm original auth_key_hash was not overwritten.
    const cfg = await stub.getAuthConfig();
    expect(cfg?.authKeyHash).toBe(authKeyHash);
  });

  it("rate limits per IP bucket, expires after window, clears on success, and evicts expired-then-LRU at 1000 buckets", async () => {
    const stub = freshStub("auth-ratelimit-test");
    const t0 = 1_700_000_000_000;

    for (let i = 1; i < LIMITS.AUTH_FAILURE_LIMIT; i++) {
      const r = await stub.recordAuthFailure("198.51.100.1", t0);
      expect(r).toEqual({ count: i, locked: false });
    }
    const tenth = await stub.recordAuthFailure("198.51.100.1", t0);
    expect(tenth).toEqual({ count: LIMITS.AUTH_FAILURE_LIMIT, locked: true });
    expect(await stub.isAuthRateLimited("198.51.100.1", t0 + 1000)).toBe(true);
    expect(await stub.isAuthRateLimited("198.51.100.2", t0 + 1000)).toBe(false);

    // Unlocks after window expires.
    expect(
      await stub.isAuthRateLimited(
        "198.51.100.1",
        t0 + LIMITS.AUTH_FAILURE_WINDOW_MS,
      ),
    ).toBe(false);

    // Clears immediately on success.
    for (let i = 0; i < LIMITS.AUTH_FAILURE_LIMIT; i++) {
      await stub.recordAuthFailure("198.51.100.3", t0);
    }
    expect(await stub.isAuthRateLimited("198.51.100.3", t0)).toBe(true);
    await stub.clearAuthFailure("198.51.100.3");
    expect(await stub.isAuthRateLimited("198.51.100.3", t0)).toBe(false);

    // Cap & eviction: fill 999 expired + 1 active owner bucket, then add a new attacker bucket.
    const tEvict = t0 + LIMITS.AUTH_FAILURE_WINDOW_MS * 10;
    await runInDurableObject(stub, async (instance) => {
      const map = (
        instance as unknown as {
          authFailures: Map<string, { count: number; windowStart: number }>;
        }
      ).authFailures;
      map.clear();
      for (let i = 0; i < LIMITS.AUTH_FAILURE_MAX_BUCKETS - 1; i++) {
        map.set(`expired-${i}`, {
          count: 5,
          windowStart: tEvict - LIMITS.AUTH_FAILURE_WINDOW_MS - 1000,
        });
      }
      map.set("active-owner", { count: 9, windowStart: tEvict - 1000 });
    });

    await stub.recordAuthFailure("new-attacker", tEvict);
    const sizeAfterExpiredEvict = await runInDurableObject(stub, async (instance) => {
      const map = (
        instance as unknown as {
          authFailures: Map<string, { count: number; windowStart: number }>;
        }
      ).authFailures;
      return {
        size: map.size,
        hasActiveOwner: map.has("active-owner"),
        hasNewAttacker: map.has("new-attacker"),
      };
    });
    expect(sizeAfterExpiredEvict).toEqual({
      size: 2,
      hasActiveOwner: true,
      hasNewAttacker: true,
    });
  });
});
