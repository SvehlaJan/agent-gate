import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { test } from "node:test";

const { subtle } = webcrypto;
const encoder = new TextEncoder();
const VAULT_PRIVATE_KEY_AAD = encoder.encode(
  "v=1|alg=A256GCM|purpose=vault-private-key",
);

async function deriveFromPassphrase(passphrase, saltBytes, iterations = 600_000) {
  const baseKey = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const masterSeed = new Uint8Array(
    await subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
      baseKey,
      256,
    ),
  );
  const hkdfKey = await subtle.importKey("raw", masterSeed, "HKDF", false, [
    "deriveBits",
    "deriveKey",
  ]);
  const authKey = new Uint8Array(
    await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: encoder.encode("agent-gate-auth-v1"),
      },
      hkdfKey,
      256,
    ),
  );
  const wrapKey = await subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes,
      info: encoder.encode("agent-gate-wrap-v1"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"],
  );
  masterSeed.fill(0);
  return { authKey, wrapKey };
}

test("600k PBKDF2 -> HKDF split -> wrap/unwrap RSA-OAEP-2048 pkcs8 private key (extractable: false)", async () => {
  const salt = new Uint8Array(16);
  webcrypto.getRandomValues(salt);

  const { authKey, wrapKey } = await deriveFromPassphrase(
    "correct-horse-battery-staple-vault-test",
    salt,
    600_000,
  );
  assert.equal(authKey.byteLength, 32);

  // Confirm deterministic derivation for same passphrase + salt.
  const second = await deriveFromPassphrase(
    "correct-horse-battery-staple-vault-test",
    salt,
    600_000,
  );
  assert.deepEqual(second.authKey, authKey);

  // Generate RSA-OAEP-2048 keypair and wrap private key (pkcs8) with AAD.
  const kp = await subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );

  const iv = new Uint8Array(12);
  webcrypto.getRandomValues(iv);
  const wrapped = await subtle.wrapKey("pkcs8", kp.privateKey, wrapKey, {
    name: "AES-GCM",
    iv,
    additionalData: VAULT_PRIVATE_KEY_AAD,
  });
  assert.ok(wrapped.byteLength > 32);

  // Unwrap with extractable: false, ["decrypt"].
  const unwrapped = await subtle.unwrapKey(
    "pkcs8",
    wrapped,
    wrapKey,
    { name: "AES-GCM", iv, additionalData: VAULT_PRIVATE_KEY_AAD },
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
  assert.equal(unwrapped.extractable, false);
  assert.deepEqual(unwrapped.usages, ["decrypt"]);

  // Confirm unwrapped private key decrypts an Item Key wrapped by the public key.
  const rawItemKey = new Uint8Array(32);
  webcrypto.getRandomValues(rawItemKey);
  const wrappedItemKey = await subtle.encrypt(
    { name: "RSA-OAEP" },
    kp.publicKey,
    rawItemKey,
  );
  const decryptedItemKey = new Uint8Array(
    await subtle.decrypt({ name: "RSA-OAEP" }, unwrapped, wrappedItemKey),
  );
  assert.deepEqual(decryptedItemKey, rawItemKey);

  // Wrong AAD must fail unwrap.
  await assert.rejects(() =>
    subtle.unwrapKey(
      "pkcs8",
      wrapped,
      wrapKey,
      {
        name: "AES-GCM",
        iv,
        additionalData: encoder.encode("v=1|alg=A256GCM|purpose=wrong"),
      },
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    ),
  );

  // Wrong passphrase must produce different authKey and fail unwrap.
  const wrong = await deriveFromPassphrase("wrong-passphrase", salt, 600_000);
  assert.notDeepEqual(wrong.authKey, authKey);
  await assert.rejects(() =>
    subtle.unwrapKey(
      "pkcs8",
      wrapped,
      wrong.wrapKey,
      { name: "AES-GCM", iv, additionalData: VAULT_PRIVATE_KEY_AAD },
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    ),
  );
});
