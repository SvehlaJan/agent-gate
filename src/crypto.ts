import type { Collection, SealedBodyEnvelope } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const IV_BYTES = 12;
const B64_CHUNK_BYTES = 0x8000;

function bytesToHex(bytes: Uint8Array): string {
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
