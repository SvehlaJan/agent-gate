export const CRYPTO_JS = `(function () {
  "use strict";

  var encoder = new TextEncoder();
  var decoder = new TextDecoder();
  var VAULT_PRIV_AAD = encoder.encode("v=1|alg=A256GCM|purpose=vault-private-key");
  var HTML_ENTITY_RE = /&(?:(lt)|(gt)|(amp)|(quot)|(apos)|(nbsp)|#(\\d+)|#x([0-9a-f]+));/gi;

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

  function stripRawTagBlock(input, tagName) {
    var lower = input.replace(/[A-Z]/g, function (c) { return c.toLowerCase(); });
    var open = "<" + tagName;
    var close = "</" + tagName;
    var out = "";
    var pos = 0;

    while (pos < input.length) {
      var start = lower.indexOf(open, pos);
      if (start === -1) {
        out += input.slice(pos);
        break;
      }
      var next = lower[start + open.length];
      if (next !== undefined && next !== ">" && next !== "/" && !/\\s/.test(next)) {
        out += input.slice(pos, start + open.length);
        pos = start + open.length;
        continue;
      }
      out += input.slice(pos, start);
      if (next === undefined) break;
      var openEnd = lower.indexOf(">", start + open.length);
      if (openEnd === -1) break;

      var searchPos = openEnd + 1;
      var nextPos = input.length;
      while (searchPos < lower.length) {
        var closeStart = lower.indexOf(close, searchPos);
        if (closeStart === -1) break;
        var i = closeStart + close.length;
        while (i < lower.length && /\\s/.test(lower[i])) i++;
        if (i < lower.length && lower[i] === ">") {
          nextPos = i + 1;
          break;
        }
        searchPos = i;
      }
      pos = nextPos;
    }
    return out;
  }

  function stripHtmlComments(input) {
    var out = "";
    var pos = 0;
    while (pos < input.length) {
      var start = input.indexOf("<!--", pos);
      if (start === -1) {
        out += input.slice(pos);
        break;
      }
      out += input.slice(pos, start);
      var end = input.indexOf("-->", start + 4);
      if (end === -1) break;
      pos = end + 3;
    }
    return out;
  }

  function decodeHtmlEntities(input) {
    return input.replace(HTML_ENTITY_RE, function (match, lt, gt, amp, quot, apos, nbsp, dec, hex) {
      if (lt) return "<";
      if (gt) return ">";
      if (amp) return "&";
      if (quot) return '"';
      if (apos) return "'";
      if (nbsp) return " ";
      if (dec || hex) {
        var cp = dec ? parseInt(dec, 10) : parseInt(hex, 16);
        if (isFinite(cp) && cp >= 0x20 && cp <= 0x10ffff) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      return match;
    });
  }

  var LEAKED_HEADER_SCAN_CHARS = 16384;
  var LEAKED_HTML_DOC_START_RE = /(?:^|\\r?\\n)\\r?\\n[ \\t]*(?=<(?:!doctype\\b|html\\b))/i;
  var LEAKED_HTML_TAG_RE = /<(?:!doctype|html|head|body|div|p|span|table|br|a|img|style|script)\\b/i;
  var LEAKED_MAIL_HEADER_RE = /(?:(?:^|\\r?\\n)(?:X-[A-Za-z0-9-]+|Received|DKIM-Signature|ARC-[A-Za-z0-9-]+|Authentication-Results|Return-Path|Delivered-To|MIME-Version|Content-Type|Content-Transfer-Encoding|Message-ID|Date|From|To|Subject)|X-Pm-[A-Za-z0-9-]+):[ \\t]/i;

  function stripLeakedHtmlHeaderPrefix(html) {
    var head = html.slice(0, LEAKED_HEADER_SCAN_CHARS);
    var match = LEAKED_HTML_DOC_START_RE.exec(head);
    if (!match) return html;
    var prefix = head.slice(0, match.index);
    if (prefix.trim().length === 0) return html;
    if (LEAKED_HTML_TAG_RE.test(prefix)) return html;
    if (!LEAKED_MAIL_HEADER_RE.test(prefix)) return html;
    return html.slice(match.index + match[0].length);
  }

  function stripHtmlToText(html, maxChars) {
    var limit = typeof maxChars === "number" && maxChars > 0 ? maxChars : 65536;
    if (!html) return "";
    var docHtml = stripLeakedHtmlHeaderPrefix(html);
    var maxRaw = Math.min(docHtml.length, Math.max(limit * 4, 65536));
    var prefix = docHtml.slice(0, maxRaw);
    var cleaned = stripHtmlComments(
      stripRawTagBlock(stripRawTagBlock(prefix, "script"), "style")
    )
      .replace(/<br\\s*\\/?>/gi, "\\n")
      .replace(/<\\/?(?:p|div|tr|li|h[1-6]|blockquote)\\b[^<>]*>/gi, "\\n")
      .replace(/<[^<>]*>/g, "");
    return decodeHtmlEntities(cleaned)
      .replace(/\\r\\n?/g, "\\n")
      .replace(/[ \\t]+\\n/g, "\\n")
      .replace(/\\n{3,}/g, "\\n\\n")
      .trim()
      .slice(0, limit);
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

  async function resealVaultSummary(privateKey, wrappedKeyB64Url, itemId, oldPayload, mutator) {
    var itemKeyRaw = null;
    try {
      itemKeyRaw = await unwrapItemKey(privateKey, wrappedKeyB64Url);
      var currentSummary = await decryptVaultPart(itemKeyRaw, itemId, "summary", oldPayload);
      var updatedSummary = mutator(currentSummary);
      var aad = buildVaultAad(itemId, "summary");
      var aesKey = await crypto.subtle.importKey(
        "raw",
        itemKeyRaw,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );

      var iv = new Uint8Array(12);
      var ivB64;
      do {
        crypto.getRandomValues(iv);
        ivB64 = toBase64Url(iv);
      } while (ivB64 === oldPayload.iv);

      var ptBytes = encoder.encode(JSON.stringify(updatedSummary));
      var ctBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv, additionalData: aad },
        aesKey,
        ptBytes
      );
      var ctBytes = new Uint8Array(ctBuf);

      // Round-trip decrypt verification before sending to server.
      var verifyPt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv, additionalData: aad },
        aesKey,
        ctBytes
      );
      var verifiedObj = JSON.parse(decoder.decode(new Uint8Array(verifyPt)));

      return {
        iv: ivB64,
        ct: toBase64Url(ctBytes),
        summary: verifiedObj
      };
    } finally {
      if (itemKeyRaw) itemKeyRaw.fill(0);
    }
  }

  window.AgentGateCrypto = {
    toBase64Url: toBase64Url,
    fromBase64Url: fromBase64Url,
    stripHtmlToText: stripHtmlToText,
    deriveFromPassphrase: deriveFromPassphrase,
    generateAndWrapVaultKey: generateAndWrapVaultKey,
    unwrapVaultPrivateKey: unwrapVaultPrivateKey,
    unwrapItemKey: unwrapItemKey,
    decryptVaultSummary: function (itemKeyRaw, itemId, payload) {
      return decryptVaultPart(itemKeyRaw, itemId, "summary", payload);
    },
    decryptVaultBody: function (itemKeyRaw, itemId, payload) {
      return decryptVaultPart(itemKeyRaw, itemId, "body", payload);
    },
    resealVaultSummary: resealVaultSummary
  };
})();
`;
