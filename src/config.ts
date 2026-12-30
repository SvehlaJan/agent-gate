import type { AppConfig, Env } from "./types";

/**
 * Architectural limits and ceilings (docs/ARCHITECTURE.md §13).
 */
export const LIMITS = {
  HEADER_BYTES: 64 * 1024,
  POSTAL_MIME_MAX_NESTING_DEPTH: 20,
  POSTAL_MIME_MAX_PART_COUNT: 50,
  POSTAL_MIME_MAX_HEADERS_SIZE: 524_288,
  CLOUDFLARE_MAX_RAW_EMAIL_BYTES: 25 * 1024 * 1024,
  DEFAULT_MAX_RAW_EMAIL_BYTES: 15_728_640,
  MAX_RAW_CONTENT_BYTES: 2 * 1024 * 1024,
  MAX_ATTACHMENT_MARKDOWN_BYTES: 512 * 1024,
  MAX_ITEM_MARKDOWN_BYTES: 2 * 1024 * 1024,
  MAX_CONTENT_BYTES: 4 * 1024 * 1024,
  MAX_DOCUMENT_TO_MARKDOWN_BYTES: 10 * 1024 * 1024,
  MAX_NON_PDF_TO_MARKDOWN_BYTES: 4 * 1024 * 1024,
  SCANNED_PDF_MIN_BYTES: 50 * 1024,
  SCANNED_PDF_MIN_TEXT_CHARS: 50,
  MAX_DOCUMENT_UPLOAD_BYTES: 10 * 1024 * 1024,
  X_GATE_META_MAX_BYTES: 4 * 1024,
  TO_MARKDOWN_TOTAL_BUDGET_MS: 12_000,
  TO_MARKDOWN_ITEM_TIMEOUT_MS: 5_000,
  BODY_QUERY_BATCH_SIZE: 25,
  BODY_QUERY_SCAN_LIMIT: 200,
  BODY_QUERY_SCAN_MAX_BYTES: 16 * 1024 * 1024,
  BODY_QUERY_SCAN_MAX_MS: 1000,
  MATCH_SNIPPET_CHARS: 200,
  INBOX_RAW_REQUEST_MAX_ITEMS: 10,
  INBOX_READ_MAX_CHARS_DEFAULT: 40_000,
  INBOX_READ_DEFAULT_TOTAL_CHARS: 80_000,
  INBOX_READ_MAX_CHARS_LIMIT: 400_000,
  MAX_ATTACHMENT_BYTES: 10 * 1024 * 1024,
  INLINE_ATTACHMENT_BYTES: 128 * 1024,
  DROP_CID_IMAGE_BYTES: 50 * 1024,
  MAX_SUBJECT_CHARS: 500,
  MAX_FILENAME_CHARS: 255,
  MAX_ATTACHMENTS: 50,
  MAX_TAGS: 5,
  MAX_REASON_CHARS: 500,
  MAX_PENDING_PER_AGENT: 3,
  MAX_PENDING_GLOBAL: 6,
  MAX_REQUESTS_PER_AGENT_HOUR: 20,
  REQUEST_TTL_MS: 15 * 60 * 1000,
  RELEASE_TTL_MS: 5 * 60 * 1000,
  REDELIVERY_GRACE_MS: 30 * 1000,
  DEFAULT_WAIT_SECONDS: 30,
  MAX_WAIT_SECONDS: 45,
  DOWNLOAD_TOKEN_TTL_MS: 3 * 60 * 1000,
  APPROVE_PAGE_SIZE: 200,
  MAX_RELEASE_ITEMS: 50,
  MAX_RELEASE_TEXT_BYTES: 4 * 1024 * 1024,
  INBOX_LIST_MAX_LIMIT: 100,
  INBOX_LIST_DEFAULT_LIMIT: 20,
  INBOX_READ_MAX_IDS: 20,
  SESSION_TTL_MS: 10 * 60 * 1000,
  AUTH_FAILURE_LIMIT: 10,
  AUTH_FAILURE_WINDOW_MS: 5 * 60 * 1000,
  AUTH_FAILURE_MAX_BUCKETS: 1000,
  ERROR_ALERT_THROTTLE_MS: 15 * 60 * 1000,
  MAX_HTTP_BODY_BYTES: 64 * 1024,
  MIN_SETUP_TOKEN_CHARS: 16,
  MIN_SESSION_SECRET_CHARS: 32,
  PBKDF2_ITERATIONS: 600_000,
  MAX_VAULT_SUMMARY_CT_BYTES: 32 * 1024,
  BULK_TAGS_MAX_IDS: 100,
  BULK_DELETE_MAX_IDS: 25,
  BULK_DELETE_MAX_BLOBS: 200,
  HTML_PREVIEW_MAX_CHARS: 64 * 1024,
  MIN_FORWARDED_DATE_YEAR: 1990,
  FORWARDED_DATE_FUTURE_SKEW_MS: 48 * 60 * 60 * 1000,
} as const;

const DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org";
const DEFAULT_DO_LOCATION_HINT: DurableObjectLocationHint = "weur";
const VALID_DO_LOCATION_HINTS = new Set<string>([
  "wnam",
  "enam",
  "sam",
  "weur",
  "eeur",
  "apac",
  "oc",
  "afr",
  "me",
]);
const FORBIDDEN_AGENT_IDS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function parseHttpsOrLoopbackUrl(raw: string, fieldName: string): URL {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid ${fieldName}: must be a valid URL`);
  }
  const isHttps = url.protocol === "https:";
  const isLoopbackHttp =
    url.protocol === "http:" && url.hostname === "127.0.0.1";
  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      `Invalid ${fieldName}: must use https:// (or http://127.0.0.1:* for dev)`,
    );
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(
      `Invalid ${fieldName}: must not include credentials, query, or fragment`,
    );
  }
  return url;
}

function parseBoolVar(raw: string | undefined, fallback: boolean, name: string): boolean {
  if (raw === undefined || raw.trim() === "") return fallback;
  const v = raw.trim().toLowerCase();
  if (v === "true") return true;
  if (v === "false") return false;
  throw new Error(`Invalid ${name}: expected "true" or "false"`);
}

function decodeBase64Strict(raw: string, fieldName: string): Uint8Array {
  const cleaned = raw.trim();
  if (!cleaned || cleaned.length % 4 !== 0 || !BASE64_RE.test(cleaned)) {
    throw new Error(`Invalid ${fieldName}: malformed base64`);
  }
  let binary: string;
  try {
    binary = atob(cleaned);
  } catch {
    throw new Error(`Invalid ${fieldName}: malformed base64`);
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function parseAgentTokens(raw: string | undefined): Map<string, string> {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Invalid AGENT_TOKENS_JSON: missing value");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid AGENT_TOKENS_JSON: malformed JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid AGENT_TOKENS_JSON: must be a JSON object");
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length === 0) {
    throw new Error("Invalid AGENT_TOKENS_JSON: must define at least one agent");
  }
  const tokens = new Map<string, string>();
  const seenTokens = new Set<string>();
  for (const [agentId, token] of entries) {
    if (
      !agentId.trim() ||
      agentId !== agentId.trim() ||
      CONTROL_CHAR_RE.test(agentId) ||
      FORBIDDEN_AGENT_IDS.has(agentId) ||
      typeof token !== "string" ||
      !token.trim() ||
      /\s/.test(token)
    ) {
      throw new Error(
        "Invalid AGENT_TOKENS_JSON: entries must map valid agent IDs to non-empty token strings",
      );
    }
    if (seenTokens.has(token)) {
      throw new Error("Invalid AGENT_TOKENS_JSON: duplicate token");
    }
    seenTokens.add(token);
    tokens.set(agentId, token);
  }
  return tokens;
}

function parseAllowedSenders(raw: string | undefined): string[] {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Invalid ALLOWED_SENDERS: missing value");
  }
  const senders = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  if (senders.length === 0) {
    throw new Error("Invalid ALLOWED_SENDERS: must list at least one address");
  }
  for (const sender of senders) {
    if (!EMAIL_RE.test(sender)) {
      throw new Error("Invalid ALLOWED_SENDERS: contains malformed email address");
    }
  }
  return senders;
}

function parseMaxRawEmailBytes(raw: string | undefined): number {
  if (raw === undefined) {
    return LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error("Invalid MAX_RAW_EMAIL_BYTES: must be a positive integer");
  }
  const value = Number(trimmed);
  if (
    !Number.isSafeInteger(value) ||
    value <= 0 ||
    value > LIMITS.CLOUDFLARE_MAX_RAW_EMAIL_BYTES
  ) {
    throw new Error(
      `Invalid MAX_RAW_EMAIL_BYTES: must be between 1 and ${LIMITS.CLOUDFLARE_MAX_RAW_EMAIL_BYTES}`,
    );
  }
  return value;
}

export function parseConfig(env: Env): AppConfig {
  const publicUrl = parseHttpsOrLoopbackUrl(
    env.PUBLIC_BASE_URL ?? "",
    "PUBLIC_BASE_URL",
  );
  if (publicUrl.pathname !== "/") {
    throw new Error(
      "Invalid PUBLIC_BASE_URL: must not include a non-root path",
    );
  }
  const publicBaseUrl = publicUrl.origin;

  const telegramUrl = parseHttpsOrLoopbackUrl(
    env.TELEGRAM_API_BASE?.trim() || DEFAULT_TELEGRAM_API_BASE,
    "TELEGRAM_API_BASE",
  );
  const telegramPath = telegramUrl.pathname.replace(/\/+$/, "");
  const telegramApiBase = `${telegramUrl.origin}${telegramPath}`;

  const rawLocationHint =
    env.DO_LOCATION_HINT?.trim() || DEFAULT_DO_LOCATION_HINT;
  if (!VALID_DO_LOCATION_HINTS.has(rawLocationHint)) {
    throw new Error(
      `Invalid DO_LOCATION_HINT: expected one of ${[...VALID_DO_LOCATION_HINTS].join(", ")}`,
    );
  }
  const doLocationHint = rawLocationHint as DurableObjectLocationHint;

  const maxRawEmailBytes = parseMaxRawEmailBytes(env.MAX_RAW_EMAIL_BYTES);
  const notifyOnErrors = parseBoolVar(
    env.NOTIFY_ON_ERRORS,
    false,
    "NOTIFY_ON_ERRORS",
  );
  const logEnabled = parseBoolVar(env.LOG_ENABLED, true, "LOG_ENABLED");

  const allowedSenders = parseAllowedSenders(env.ALLOWED_SENDERS);
  const agentTokens = parseAgentTokens(env.AGENT_TOKENS_JSON);

  const inboxKeyBytes = decodeBase64Strict(env.INBOX_KEY ?? "", "INBOX_KEY");
  if (inboxKeyBytes.byteLength !== 32) {
    throw new Error("Invalid INBOX_KEY: decoded key must be exactly 32 bytes");
  }

  if (
    typeof env.SESSION_SECRET !== "string" ||
    env.SESSION_SECRET.trim().length < LIMITS.MIN_SESSION_SECRET_CHARS
  ) {
    throw new Error(
      `Invalid SESSION_SECRET: must be at least ${LIMITS.MIN_SESSION_SECRET_CHARS} characters`,
    );
  }

  return {
    publicBaseUrl,
    publicOrigin: publicUrl.origin,
    doLocationHint,
    maxRawEmailBytes,
    notifyOnErrors,
    logEnabled,
    telegramApiBase,
    allowedSenders,
    agentTokens,
    inboxKeyBytes,
    sessionSecret: env.SESSION_SECRET,
    telegramBotToken: env.TELEGRAM_BOT_TOKEN ?? "",
    telegramChatId: env.TELEGRAM_CHAT_ID ?? "",
    setupToken: env.SETUP_TOKEN,
  };
}
