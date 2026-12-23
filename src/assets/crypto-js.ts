export const CRYPTO_JS = `(function () {
  "use strict";

  var encoder = new TextEncoder();
  var decoder = new TextDecoder();
  var VAULT_PRIV_AAD = encoder.encode("v=1|alg=A256GCM|purpose=vault-private-key");

  function toBase64Url(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  function fromBase64Url(str) {
    var pad = (4 - (str.length % 4)) % 4;
    var b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function buildVaultAad(itemId, part) {
    return encoder.encode(
      "v=1|alg=RSA-OAEP-256+A256GCM|id=" + itemId + "|collection=vault|part=" + part
    );
  }

  async function deriveFromPassphrase(passphrase, kdfParams) {
    var salt = fromBase64Url(kdfParams.salt);
    var baseKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    var masterSeed = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: salt,
          iterations: kdfParams.iterations
        },
        baseKey,
        256
      )
    );
    try {
      var hkdfKey = await crypto.subtle.importKey(
        "raw",
        masterSeed,
        "HKDF",
        false,
        ["deriveBits", "deriveKey"]
      );
      var authKey = new Uint8Array(
        await crypto.subtle.deriveBits(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: salt,
            info: encoder.encode("agent-gate-auth-v1")
          },
          hkdfKey,
          256
        )
      );
      var wrapKey = await crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: salt,
          info: encoder.encode("agent-gate-wrap-v1")
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["wrapKey", "unwrapKey"]
      );
      return { authKey: authKey, wrapKey: wrapKey };
    } finally {
      masterSeed.fill(0);
    }
  }

  async function generateAndWrapVaultKey(wrapKey) {
    var kp = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256"
      },
      true,
      ["encrypt", "decrypt"]
    );
    var rawPub = await crypto.subtle.exportKey("jwk", kp.publicKey);
    var publicKeyJwk = {
      kty: "RSA",
      alg: "RSA-OAEP-256",
      n: rawPub.n,
      e: rawPub.e
    };
    var iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    var wrapped = await crypto.subtle.wrapKey(
      "pkcs8",
      kp.privateKey,
      wrapKey,
      { name: "AES-GCM", iv: iv, additionalData: VAULT_PRIV_AAD }
    );
    return {
      publicKeyJwk: publicKeyJwk,
      wrappedPrivateKey: {
        v: 1,
        alg: "A256GCM",
        format: "pkcs8",
        iv: toBase64Url(iv),
        wrappedKey: toBase64Url(new Uint8Array(wrapped))
      }
    };
  }

  async function unwrapVaultPrivateKey(wrapKey, wrappedEnv) {
    var iv = fromBase64Url(wrappedEnv.iv);
    var wrapped = fromBase64Url(wrappedEnv.wrappedKey);
    return crypto.subtle.unwrapKey(
      "pkcs8",
      wrapped,
      wrapKey,
      { name: "AES-GCM", iv: iv, additionalData: VAULT_PRIV_AAD },
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"]
    );
  }

  async function unwrapItemKey(privateKey, wrappedKeyB64Url) {
    var ct = fromBase64Url(wrappedKeyB64Url);
    var raw = await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privateKey,
      ct
    );
    return new Uint8Array(raw);
  }

  async function decryptVaultPart(itemKeyRaw, itemId, part, payload) {
    var aesKey = await crypto.subtle.importKey(
      "raw",
      itemKeyRaw,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    var iv = fromBase64Url(payload.iv);
    var ct = fromBase64Url(payload.ct);
    var pt = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData: buildVaultAad(itemId, part)
      },
      aesKey,
      ct
    );
    return JSON.parse(decoder.decode(new Uint8Array(pt)));
  }

  window.AgentGateCrypto = {
    toBase64Url: toBase64Url,
    fromBase64Url: fromBase64Url,
    deriveFromPassphrase: deriveFromPassphrase,
    generateAndWrapVaultKey: generateAndWrapVaultKey,
    unwrapVaultPrivateKey: unwrapVaultPrivateKey,
    unwrapItemKey: unwrapItemKey,
    decryptVaultSummary: function (itemKeyRaw, itemId, payload) {
      return decryptVaultPart(itemKeyRaw, itemId, "summary", payload);
    },
    decryptVaultBody: function (itemKeyRaw, itemId, payload) {
      return decryptVaultPart(itemKeyRaw, itemId, "body", payload);
    }
  };
})();
`;
