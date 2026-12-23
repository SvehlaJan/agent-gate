export type Collection = "inbox" | "vault";

export type EnvelopeAlg = "A256GCM" | "RSA-OAEP-256+A256GCM";

export type AccessRequestStatus = "pending" | "approved" | "denied";

export interface Env {
  GATE_DO: DurableObjectNamespace;
  BLOBS: R2Bucket;

  // [vars] (docs/ARCHITECTURE.md §12)
  PUBLIC_BASE_URL: string;
  DO_LOCATION_HINT: string;
  MAX_RAW_EMAIL_BYTES: string;
  NOTIFY_ON_ERRORS: string;
  LOG_ENABLED: string;
  TELEGRAM_API_BASE?: string;

  // Secrets (docs/ARCHITECTURE.md §12)
  ALLOWED_SENDERS: string;
  AGENT_TOKENS_JSON: string;
  INBOX_KEY: string;
  SESSION_SECRET: string;
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
  SETUP_TOKEN?: string;
}

export interface AppConfig {
  publicBaseUrl: string;
  publicOrigin: string;
  doLocationHint: DurableObjectLocationHint;
  maxRawEmailBytes: number;
  notifyOnErrors: boolean;
  logEnabled: boolean;
  telegramApiBase: string;
  allowedSenders: string[];
  agentTokens: Map<string, string>;
  inboxKeyBytes: Uint8Array;
  sessionSecret: string;
  telegramBotToken: string;
  telegramChatId: string;
  setupToken?: string;
}

export interface AttachmentMetadata {
  index: number;
  filename: string;
  content_type: string;
  size: number;
}

export interface AttachmentDescriptor extends AttachmentMetadata {
  blob_key: string;
  iv: string;
}

export interface ItemMetadata {
  from: string;
  forwarded_from: string | null;
  subject: string;
  date: string;
  attachments: AttachmentMetadata[];
}

export interface ItemHeaders {
  from: string;
  to: string;
  subject: string;
  date: string;
  message_id: string;
}

export interface ItemContent {
  headers: ItemHeaders;
  forwarded_from: string | null;
  text: string | null;
  html: string | null;
  attachments: AttachmentDescriptor[];
}

export interface SealedPayload {
  iv: string;
  ct: string;
}

export interface SealedSummaryEnvelope {
  v: 1;
  alg: "RSA-OAEP-256+A256GCM";
  wrappedKey: string;
  summary: SealedPayload;
}

export interface SealedBodyEnvelope {
  v: 1;
  alg: EnvelopeAlg;
  body: SealedPayload;
}

export interface DownloadTokenMeta {
  agentId: string;
  collection: Collection;
  blobKey: string;
  itemKey: Uint8Array;
  iv: string;
  itemId: string;
  attIndex: number;
  filename: string;
  contentType: string;
  size: number;
  expiresAt: number;
}

export interface InlineAttachment {
  index: number;
  filename: string;
  content_type: string;
  size: number;
  text: string;
}

export interface DownloadableAttachment {
  index: number;
  filename: string;
  content_type: string;
  size: number;
  download_url: string;
  expires_in_seconds: number;
  single_use: true;
}
