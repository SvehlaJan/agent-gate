import { LIMITS } from "./config";
import type {
  Collection,
  KdfParams,
  SealedBodyEnvelope,
  SealedConfigEnvelope,
  SealedSummaryEnvelope,
  SetupValidationResult,
  WrappedPrivateKeyEnvelope,
} from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const IV_BYTES = 12;
const B64_CHUNK_BYTES = 0x8000;
const PRIVATE_JWK_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth"] as const;

export const VAULT_PRIVATE_KEY_AAD = encoder.encode(
  "v=1|alg=A256GCM|purpose=vault-private-key",
);

export const ANONYMIZER_PROFILE_AAD = encoder.encode(
  "v=1|alg=A256GCM|purpose=anonymizer-profile",
);

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function toBase64Url(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += B64_CHUNK_BYTES) {
    const chunk = bytes.subarray(i, i + B64_CHUNK_BYTES);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlIndex(ch: string): number {
  const c = ch.charCodeAt(0);
  if (c >= 65 && c <= 90) return c - 65; // A-Z
  if (c >= 97 && c <= 122) return c - 71; // a-z
  if (c >= 48 && c <= 57) return c + 4; // 0-9
  if (ch === "-") return 62;
  if (ch === "_") return 63;
  return -1;
}

export function fromBase64Url(s: string): Uint8Array {
  if (typeof s !== "string" || !BASE64URL_RE.test(s) || s.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  if (s.length === 0) return new Uint8Array(0);
  const rem = s.length % 4;
  if (rem === 2 && (base64UrlIndex(s[s.length - 1]) & 0x0f) !== 0) {
    throw new Error("Invalid base64url string");
  }
  if (rem === 3 && (base64UrlIndex(s[s.length - 1]) & 0x03) !== 0) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - rem) % 4;
  const padded = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function generateUuidV7(nowMs: number = Date.now()): string {
  const ts = Math.trunc(nowMs);
  if (!Number.isFinite(ts) || ts < 0 || ts > 0xffff_ffff_ffff) {
    throw new RangeError("Invalid UUIDv7 timestamp");
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);

  let remaining = ts;
  for (let i = 5; i >= 0; i--) {
    bytes[i] = remaining % 256;
    remaining = Math.floor(remaining / 256);
  }

  // RFC 9562 version 7 (0b0111) and variant 1 (0b10)
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Always hashes both inputs to fixed 32-byte SHA-256 digests before calling
 * `crypto.subtle.timingSafeEqual`, which throws TypeError on unequal lengths.
 */
export async function sha256TimingSafeEqual(
  a: string | Uint8Array,
  b: string | Uint8Array,
): Promise<boolean> {
  const bufA = typeof a === "string" ? encoder.encode(a) : a;
  const bufB = typeof b === "string" ? encoder.encode(b) : b;
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", bufA),
    crypto.subtle.digest("SHA-256", bufB),
  ]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

export async function hmacSha256Hex(
  secret: string,
  message: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export function buildAad(params: {
  alg: "A256GCM" | "RSA-OAEP-256+A256GCM";
  id: string;
  collection: Collection;
  part: "body" | "summary" | `att:${number}`;
}): Uint8Array {
  return encoder.encode(
    `v=1|alg=${params.alg}|id=${params.id}|collection=${params.collection}|part=${params.part}`,
  );
}

export type KeyUsage =
  | "decrypt"
  | "deriveBits"
  | "deriveKey"
  | "encrypt"
  | "sign"
  | "unwrapKey"
  | "verify"
  | "wrapKey";

export async function importAesKey(
  raw32: Uint8Array,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  if (raw32.byteLength !== 32) {
    throw new Error("AES-256 key must be exactly 32 bytes");
  }
  return crypto.subtle.importKey(
    "raw",
    raw32,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export async function sealBytes(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<{ iv: Uint8Array; ciphertext: Uint8Array }> {
  const iv = new Uint8Array(IV_BYTES);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    plaintext,
  );
  return { iv, ciphertext: new Uint8Array(ct) };
}

export async function openBytes(
  key: CryptoKey,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (iv.byteLength !== IV_BYTES) {
    throw new Error(`AES-GCM IV must be exactly ${IV_BYTES} bytes`);
  }
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    ciphertext,
  );
  return new Uint8Array(pt);
}

export async function sealInboxBody(
  key: CryptoKey,
  itemId: string,
  contentJson: string,
): Promise<SealedBodyEnvelope> {
  const aad = buildAad({
    alg: "A256GCM",
    id: itemId,
    collection: "inbox",
    part: "body",
  });
  const { iv, ciphertext } = await sealBytes(key, encoder.encode(contentJson), aad);
  return {
    v: 1,
    alg: "A256GCM",
    body: {
      iv: toBase64Url(iv),
      ct: toBase64Url(ciphertext),
    },
  };
}

export async function openInboxBody(
  key: CryptoKey,
  itemId: string,
  envelope: SealedBodyEnvelope,
): Promise<string> {
  if (!envelope || envelope.v !== 1) {
    throw new Error("Unsupported envelope version");
  }
  if (envelope.alg !== "A256GCM") {
    throw new Error("Unsupported envelope algorithm for inbox body");
  }
  if (
    !envelope.body ||
    typeof envelope.body.iv !== "string" ||
    typeof envelope.body.ct !== "string"
  ) {
    throw new Error("Malformed sealed body envelope");
  }
  const iv = fromBase64Url(envelope.body.iv);
  if (iv.byteLength !== IV_BYTES) {
    throw new Error(`AES-GCM IV must be exactly ${IV_BYTES} bytes`);
  }
  const ct = fromBase64Url(envelope.body.ct);
  const aad = buildAad({
    alg: "A256GCM",
    id: itemId,
    collection: "inbox",
    part: "body",
  });
  const pt = await openBytes(key, iv, ct, aad);
  return decoder.decode(pt);
}

export async function sealAnonymizerProfile(
  key: CryptoKey,
  profileJson: string,
): Promise<SealedConfigEnvelope> {
  const { iv, ciphertext } = await sealBytes(
    key,
    encoder.encode(profileJson),
    ANONYMIZER_PROFILE_AAD,
  );
  return {
    v: 1,
    alg: "A256GCM",
    payload: {
      iv: toBase64Url(iv),
      ct: toBase64Url(ciphertext),
    },
  };
}

export async function openAnonymizerProfile(
  key: CryptoKey,
  envelope: SealedConfigEnvelope,
): Promise<string> {
  if (!envelope || envelope.v !== 1) {
    throw new Error("Unsupported config envelope version");
  }
  if (envelope.alg !== "A256GCM") {
    throw new Error("Unsupported envelope algorithm for anonymizer profile");
  }
  if (
    !envelope.payload ||
    typeof envelope.payload.iv !== "string" ||
    typeof envelope.payload.ct !== "string"
  ) {
    throw new Error("Malformed sealed config envelope");
  }
  const iv = fromBase64Url(envelope.payload.iv);
  if (iv.byteLength !== IV_BYTES) {
    throw new Error(`AES-GCM IV must be exactly ${IV_BYTES} bytes`);
  }
  const ct = fromBase64Url(envelope.payload.ct);
  const pt = await openBytes(key, iv, ct, ANONYMIZER_PROFILE_AAD);
  return decoder.decode(pt);
}

export async function sha256Base64Url(
  input: string | Uint8Array,
): Promise<string> {
  const buf = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return toBase64Url(new Uint8Array(digest));
}

export async function sealVaultSummary(
  itemKey: CryptoKey,
  itemId: string,
  wrappedKeyB64Url: string,
  summaryJson: string,
): Promise<SealedSummaryEnvelope> {
  const aad = buildAad({
    alg: "RSA-OAEP-256+A256GCM",
    id: itemId,
    collection: "vault",
    part: "summary",
  });
  const { iv, ciphertext } = await sealBytes(
    itemKey,
    encoder.encode(summaryJson),
    aad,
  );
  return {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    wrappedKey: wrappedKeyB64Url,
    summary: {
      iv: toBase64Url(iv),
      ct: toBase64Url(ciphertext),
    },
  };
}

export async function openVaultSummary(
  itemKey: CryptoKey,
  itemId: string,
  envelope: SealedSummaryEnvelope,
): Promise<string> {
  if (!envelope || envelope.v !== 1) {
    throw new Error("Unsupported envelope version");
  }
  if (envelope.alg !== "RSA-OAEP-256+A256GCM") {
    throw new Error("Unsupported envelope algorithm for vault summary");
  }
  if (
    !envelope.summary ||
    typeof envelope.summary.iv !== "string" ||
    typeof envelope.summary.ct !== "string"
  ) {
    throw new Error("Malformed sealed summary envelope");
  }
  const iv = fromBase64Url(envelope.summary.iv);
  if (iv.byteLength !== IV_BYTES) {
    throw new Error(`AES-GCM IV must be exactly ${IV_BYTES} bytes`);
  }
  const ct = fromBase64Url(envelope.summary.ct);
  const aad = buildAad({
    alg: "RSA-OAEP-256+A256GCM",
    id: itemId,
    collection: "vault",
    part: "summary",
  });
  const pt = await openBytes(itemKey, iv, ct, aad);
  return decoder.decode(pt);
}

export async function sealVaultBody(
  itemKey: CryptoKey,
  itemId: string,
  contentJson: string,
): Promise<SealedBodyEnvelope> {
  const aad = buildAad({
    alg: "RSA-OAEP-256+A256GCM",
    id: itemId,
    collection: "vault",
    part: "body",
  });
  const { iv, ciphertext } = await sealBytes(
    itemKey,
    encoder.encode(contentJson),
    aad,
  );
  return {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    body: {
      iv: toBase64Url(iv),
      ct: toBase64Url(ciphertext),
    },
  };
}

export async function openVaultBody(
  itemKey: CryptoKey,
  itemId: string,
  envelope: SealedBodyEnvelope,
): Promise<string> {
  if (!envelope || envelope.v !== 1) {
    throw new Error("Unsupported envelope version");
  }
  if (envelope.alg !== "RSA-OAEP-256+A256GCM") {
    throw new Error("Unsupported envelope algorithm for vault body");
  }
  if (
    !envelope.body ||
    typeof envelope.body.iv !== "string" ||
    typeof envelope.body.ct !== "string"
  ) {
    throw new Error("Malformed sealed body envelope");
  }
  const iv = fromBase64Url(envelope.body.iv);
  if (iv.byteLength !== IV_BYTES) {
    throw new Error(`AES-GCM IV must be exactly ${IV_BYTES} bytes`);
  }
  const ct = fromBase64Url(envelope.body.ct);
  const aad = buildAad({
    alg: "RSA-OAEP-256+A256GCM",
    id: itemId,
    collection: "vault",
    part: "body",
  });
  const pt = await openBytes(itemKey, iv, ct, aad);
  return decoder.decode(pt);
}

export async function importVaultPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  const cleanJwk: JsonWebKey = {
    kty: "RSA",
    alg: "RSA-OAEP-256",
    n: jwk.n,
    e: jwk.e,
    ext: false,
    key_ops: ["encrypt"],
  };
  return crypto.subtle.importKey(
    "jwk",
    cleanJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
}

export async function wrapItemKey(
  publicKey: CryptoKey,
  rawItemKey32: Uint8Array,
): Promise<string> {
  if (rawItemKey32.byteLength !== 32) {
    throw new Error("Item key must be exactly 32 bytes");
  }
  const wrapped = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    publicKey,
    rawItemKey32,
  );
  return toBase64Url(new Uint8Array(wrapped));
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Strict server-side validation for POST /api/setup (docs/ARCHITECTURE.md §5.2).
 */
export async function validateSetupPayload(
  raw: unknown,
): Promise<SetupValidationResult> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errorCode: "invalid_payload", message: "Expected JSON object" };
  }

  // 1. public_key_jwk
  const jwk = raw.public_key_jwk;
  if (!isPlainRecord(jwk)) {
    return { ok: false, errorCode: "jwk_bad_kty", message: "public_key_jwk must be an object" };
  }
  for (const field of PRIVATE_JWK_FIELDS) {
    if (field in jwk && jwk[field] !== undefined) {
      return {
        ok: false,
        errorCode: "jwk_private_field",
        message: "public_key_jwk must not contain private key fields",
      };
    }
  }
  if (jwk.kty !== "RSA") {
    return { ok: false, errorCode: "jwk_bad_kty", message: "public_key_jwk.kty must be RSA" };
  }
  if (jwk.alg !== "RSA-OAEP-256") {
    return {
      ok: false,
      errorCode: "jwk_bad_alg",
      message: "public_key_jwk.alg must be RSA-OAEP-256",
    };
  }
  if (typeof jwk.n !== "string" || typeof jwk.e !== "string") {
    return {
      ok: false,
      errorCode: "jwk_bad_modulus",
      message: "public_key_jwk must include string n and e",
    };
  }
  let nBytes: Uint8Array;
  try {
    nBytes = fromBase64Url(jwk.n);
  } catch {
    return {
      ok: false,
      errorCode: "jwk_bad_modulus",
      message: "public_key_jwk.n is not valid base64url",
    };
  }
  if (nBytes.byteLength !== 256 || (nBytes[0] & 0x80) === 0) {
    return {
      ok: false,
      errorCode: "jwk_bad_modulus",
      message: "public_key_jwk must be a 2048-bit RSA key",
    };
  }
  let eBytes: Uint8Array;
  try {
    eBytes = fromBase64Url(jwk.e);
  } catch {
    return {
      ok: false,
      errorCode: "jwk_bad_exponent",
      message: "public_key_jwk.e is not valid base64url",
    };
  }
  if (eBytes.byteLength === 0) {
    return {
      ok: false,
      errorCode: "jwk_bad_exponent",
      message: "public_key_jwk.e must be non-empty",
    };
  }
  if (jwk.key_ops !== undefined) {
    if (
      !Array.isArray(jwk.key_ops) ||
      jwk.key_ops.some((op) => op !== "encrypt")
    ) {
      return {
        ok: false,
        errorCode: "jwk_bad_key_ops",
        message: "public_key_jwk.key_ops must contain only 'encrypt'",
      };
    }
  }
  const cleanPublicKeyJwk: JsonWebKey = {
    kty: "RSA",
    alg: "RSA-OAEP-256",
    n: jwk.n,
    e: jwk.e,
  };
  try {
    await importVaultPublicKey(cleanPublicKeyJwk);
  } catch {
    return {
      ok: false,
      errorCode: "jwk_import_failed",
      message: "public_key_jwk could not be imported as RSA-OAEP-256",
    };
  }

  // 2. kdf_params_json
  const kdf = raw.kdf_params_json;
  if (!isPlainRecord(kdf) || kdf.v !== 1 || kdf.alg !== "PBKDF2-SHA256") {
    return {
      ok: false,
      errorCode: "kdf_bad_params",
      message: "kdf_params_json must specify v: 1 and alg: 'PBKDF2-SHA256'",
    };
  }
  if (
    typeof kdf.iterations !== "number" ||
    !Number.isSafeInteger(kdf.iterations) ||
    kdf.iterations < LIMITS.PBKDF2_ITERATIONS
  ) {
    return {
      ok: false,
      errorCode: "kdf_bad_iterations",
      message: `kdf_params_json.iterations must be an integer >= ${LIMITS.PBKDF2_ITERATIONS}`,
    };
  }
  if (typeof kdf.salt !== "string") {
    return {
      ok: false,
      errorCode: "kdf_bad_salt",
      message: "kdf_params_json.salt must be a base64url string",
    };
  }
  let saltBytes: Uint8Array;
  try {
    saltBytes = fromBase64Url(kdf.salt);
  } catch {
    return {
      ok: false,
      errorCode: "kdf_bad_salt",
      message: "kdf_params_json.salt is not valid base64url",
    };
  }
  if (saltBytes.byteLength < 16) {
    return {
      ok: false,
      errorCode: "kdf_bad_salt",
      message: "kdf_params_json.salt must decode to at least 16 bytes",
    };
  }
  const cleanKdfParams: KdfParams = {
    v: 1,
    alg: "PBKDF2-SHA256",
    salt: kdf.salt,
    iterations: kdf.iterations,
  };

  // 3. authKey
  if (typeof raw.authKey !== "string") {
    return {
      ok: false,
      errorCode: "invalid_auth_key",
      message: "authKey must be a base64url string",
    };
  }
  let authKeyBytes: Uint8Array;
  try {
    authKeyBytes = fromBase64Url(raw.authKey);
  } catch {
    return {
      ok: false,
      errorCode: "invalid_auth_key",
      message: "authKey is not valid base64url",
    };
  }
  if (authKeyBytes.byteLength !== 32) {
    return {
      ok: false,
      errorCode: "invalid_auth_key",
      message: "authKey must decode to exactly 32 bytes",
    };
  }

  // 4. wrapped_private_key_json
  const wrapped = raw.wrapped_private_key_json;
  if (
    !isPlainRecord(wrapped) ||
    wrapped.v !== 1 ||
    wrapped.alg !== "A256GCM" ||
    wrapped.format !== "pkcs8" ||
    typeof wrapped.iv !== "string" ||
    typeof wrapped.wrappedKey !== "string"
  ) {
    return {
      ok: false,
      errorCode: "invalid_wrapped_key",
      message: "wrapped_private_key_json must be a v1 A256GCM pkcs8 envelope",
    };
  }
  let wrappedIv: Uint8Array;
  let wrappedKeyBytes: Uint8Array;
  try {
    wrappedIv = fromBase64Url(wrapped.iv);
    wrappedKeyBytes = fromBase64Url(wrapped.wrappedKey);
  } catch {
    return {
      ok: false,
      errorCode: "invalid_wrapped_key",
      message: "wrapped_private_key_json contains invalid base64url",
    };
  }
  if (wrappedIv.byteLength !== IV_BYTES || wrappedKeyBytes.byteLength < 32) {
    return {
      ok: false,
      errorCode: "invalid_wrapped_key",
      message: "wrapped_private_key_json iv or wrappedKey length is invalid",
    };
  }
  const cleanWrappedPrivateKey: WrappedPrivateKeyEnvelope = {
    v: 1,
    alg: "A256GCM",
    format: "pkcs8",
    iv: wrapped.iv,
    wrappedKey: wrapped.wrappedKey,
  };

  return {
    ok: true,
    publicKeyJwk: cleanPublicKeyJwk,
    kdfParams: cleanKdfParams,
    wrappedPrivateKey: cleanWrappedPrivateKey,
    authKeyBytes,
  };
}

async function hmacSha256Raw(
  secret: string,
  message: string,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return new Uint8Array(sig);
}

export async function signSessionToken(
  secret: string,
  expMs: number,
): Promise<string> {
  if (!Number.isSafeInteger(expMs) || expMs <= 0) {
    throw new RangeError("Session expiry must be a positive safe integer");
  }
  const mac = await hmacSha256Raw(secret, `session:${expMs}`);
  return `${toBase64Url(encoder.encode(String(expMs)))}.${toBase64Url(mac)}`;
}

const fatalUtf8 = new TextDecoder("utf-8", { fatal: true });

export async function verifySessionToken(
  secret: string,
  token: string,
  nowMs: number = Date.now(),
): Promise<{ ok: true; expMs: number } | { ok: false }> {
  if (typeof token !== "string") return { ok: false };
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return { ok: false };

  let expStr: string;
  let providedMac: Uint8Array;
  try {
    const expBytes = fromBase64Url(parts[0]);
    expStr = fatalUtf8.decode(expBytes);
    providedMac = fromBase64Url(parts[1]);
  } catch {
    return { ok: false };
  }

  if (!/^\d+$/.test(expStr) || providedMac.byteLength !== 32) {
    return { ok: false };
  }
  const expMs = Number(expStr);
  if (!Number.isSafeInteger(expMs) || expMs <= nowMs) {
    return { ok: false };
  }

  const expectedMac = await hmacSha256Raw(secret, `session:${expMs}`);
  const ok = await sha256TimingSafeEqual(providedMac, expectedMac);
  if (!ok) return { ok: false };

  return { ok: true, expMs };
}
