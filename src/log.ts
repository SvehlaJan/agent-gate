import type { AppConfig } from "./types";

const encoder = new TextEncoder();

/**
 * Strict allowlist of log keys (docs/ARCHITECTURE.md §11).
 * Never add body, subject, address, filename, reason, token, key, raw IP, or header value fields.
 */
const ALLOWED_LOG_KEYS = new Set([
  "traceId",
  "event",
  "outcome",
  "errorCode",
  "agentId",
  "toolName",
  "itemId",
  "requestId",
  "collection",
  "headerNames",
  // Counts
  "itemCount",
  "tagCount",
  "attachmentCount",
  "missingCount",
  "truncatedCount",
  "inlineCount",
  "downloadableCount",
  "deletedCount",
  "failedCount",
  "updatedCount",
  "skippedCount",
  "failureCount",
  // Byte sizes
  "rawSize",
  "headerBytes",
  "contentBytes",
  "attachmentBytes",
  "textBytes",
  "inlineBytes",
  // Timings
  "parseMs",
  "blobMs",
  "durationMs",
  "waitMs",
  // HTTP & IP tag
  "status",
  "ipTag",
]);

const HEADER_POSITION_ERROR_CODES = new Set([
  "non_trace_before_ar",
  "non_trace_before_arc",
  "missing_ar",
  "missing_arc",
]);

const MAX_HEADER_NAMES = 20;
const MAX_HEADER_NAME_LENGTH = 64;

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function generateTraceId(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function sanitizeHeaderNames(names: string[]): string[] {
  const out: string[] = [];
  for (const name of names) {
    if (out.length >= MAX_HEADER_NAMES) break;
    if (typeof name !== "string") continue;
    const cleaned = name
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "")
      .slice(0, MAX_HEADER_NAME_LENGTH);
    if (cleaned.length > 0) {
      out.push(cleaned);
    }
  }
  return out;
}

function parseIpv4(ip: string): string | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums.join(".");
}

function expandIpv6ToHextets(ip: string): string[] | null {
  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string, allowIpv4: boolean): string[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const groups: string[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        // RFC 4291 §2.2: embedded dotted-quad IPv4 is only valid as the least-significant 32 bits.
        if (!allowIpv4 || i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (!v4) return null;
        const octets = v4.split(".").map(Number);
        groups.push(((octets[0] << 8) | octets[1]).toString(16).padStart(4, "0"));
        groups.push(((octets[2] << 8) | octets[3]).toString(16).padStart(4, "0"));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        groups.push(tok.padStart(4, "0"));
      }
    }
    return groups;
  };

  const left = parseSide(halves[0], halves.length === 1);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1], true);
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...Array<string>(missing).fill("0000"), ...right];
}

/**
 * Normalizes a client IP for rate limiting and HMAC tagging.
 * Returns canonical IPv4 or `::`-expanded IPv6 `/64` prefix, or `null` if invalid.
 */
export function normalizeClientIp(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  const v4 = parseIpv4(trimmed);
  if (v4) return v4;
  if (!trimmed.includes(":")) return null;
  const groups = expandIpv6ToHextets(trimmed);
  if (!groups) return null;
  // IPv4-mapped IPv6 (::ffff:0:0/96) normalizes identically to bare IPv4.
  if (
    groups[0] === "0000" &&
    groups[1] === "0000" &&
    groups[2] === "0000" &&
    groups[3] === "0000" &&
    groups[4] === "0000" &&
    groups[5] === "ffff"
  ) {
    const hi = parseInt(groups[6], 16);
    const lo = parseInt(groups[7], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return `${groups[0]}:${groups[1]}:${groups[2]}:${groups[3]}::/64`;
}

/**
 * Computes an 8-hex-char HMAC tag strictly from `CF-Connecting-IP` (never `X-Forwarded-For`).
 */
export async function computeIpTag(
  secret: string,
  request: Request,
): Promise<string | undefined> {
  const rawIp = request.headers.get("CF-Connecting-IP");
  if (!rawIp) return undefined;
  const normalized = normalizeClientIp(rawIp);
  if (!normalized) return undefined;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(`ip:${normalized}`)),
  );
  return bytesToHex(sig).slice(0, 8);
}

export function logEvent(
  cfg: Pick<AppConfig, "logEnabled">,
  fields: Record<string, unknown>,
): void {
  if (!cfg.logEnabled) return;

  const safe: Record<string, unknown> = {};
  const errorCode =
    typeof fields.errorCode === "string" ? fields.errorCode : undefined;

  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined || !ALLOWED_LOG_KEYS.has(key)) continue;
    if (key === "headerNames") {
      if (
        !errorCode ||
        !HEADER_POSITION_ERROR_CODES.has(errorCode) ||
        !Array.isArray(value)
      ) {
        continue;
      }
      safe.headerNames = sanitizeHeaderNames(value);
      continue;
    }
    if (
      typeof value === "string" ||
      (typeof value === "number" && Number.isFinite(value)) ||
      typeof value === "boolean"
    ) {
      safe[key] = value;
    }
  }

  console.log(JSON.stringify(safe));
}
