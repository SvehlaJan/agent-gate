import type { GateDO } from "./gate-do";

export type Collection = "inbox" | "vault";

export type EnvelopeAlg = "A256GCM" | "RSA-OAEP-256+A256GCM";

export type AccessRequestStatus = "pending" | "approved" | "denied";

export interface Env {
  GATE_DO: DurableObjectNamespace<GateDO>;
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
  forwarded_date?: string | null;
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
  forwarded_date?: string | null;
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

export interface KdfParams {
  v: 1;
  alg: "PBKDF2-SHA256";
  salt: string;
  iterations: number;
}

export interface WrappedPrivateKeyEnvelope {
  v: 1;
  alg: "A256GCM";
  format: "pkcs8";
  iv: string;
  wrappedKey: string;
}

export type SetupValidationResult =
  | {
      ok: true;
      publicKeyJwk: JsonWebKey;
      kdfParams: KdfParams;
      wrappedPrivateKey: WrappedPrivateKeyEnvelope;
      authKeyBytes: Uint8Array;
    }
  | {
      ok: false;
      errorCode: string;
      message: string;
    };

export interface DownloadTokenMeta {
  agentId: string;
  collection: Collection;
  blobKey: string;
  itemKey: Uint8Array | null;
  iv: string;
  itemId: string;
  attIndex: number;
  filename: string;
  contentType: string;
  size: number;
  expiresAt: number;
}

export type MintDownloadTokenInput = Omit<DownloadTokenMeta, "expiresAt">;

export interface PublicDownloadMeta {
  agentId: string;
  collection: Collection;
  blobKey: string;
  itemKey: string | null;
  iv: string;
  itemId: string;
  attIndex: number;
  filename: string;
  contentType: string;
  size: number;
}

export interface PutItemInput {
  id: string;
  collection: Collection;
  tags: string[];
  metadata: ItemMetadata | null;
  summary: SealedSummaryEnvelope | null;
  messageIdHmac: string;
  attachmentCount: number;
  createdAt: number;
  body: SealedBodyEnvelope;
}

export interface TagsListResult {
  inbox: { total: number; tags: Record<string, number> };
  vault: { total: number; tags: Record<string, number> };
}

export interface InboxListParams {
  tags?: string[];
  from?: string;
  q?: string;
  since?: number;
  until?: number;
  has_attachments?: boolean;
  before?: string;
  after?: string;
  limit?: number;
}

export interface InboxListItem {
  id: string;
  created_at: number;
  tags: string[];
  metadata: ItemMetadata;
}

export interface InboxListResult {
  items: InboxListItem[];
  next_before: string | null;
}

export type InlineCandidateAttachment = AttachmentDescriptor;

export interface InboxReadDoItem {
  id: string;
  created_at: number;
  tags: string[];
  content: {
    headers: ItemHeaders;
    forwarded_from: string | null;
    forwarded_date: string | null;
    text: string | null;
    html: string | null;
  };
  has_html: boolean;
  inline_candidates: InlineCandidateAttachment[];
  downloadable_attachments: DownloadableAttachment[];
}

export interface InboxReadDoResult {
  disabled?: boolean;
  items: InboxReadDoItem[];
  missing: string[];
  truncated: string[];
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

export interface ApproveItemSummary {
  id: string;
  tags: string[];
  created_at: number;
  wrappedKey: string;
  summary: SealedPayload;
}

export type ApproveContextResult =
  | {
      status: "ok";
      requestId: string;
      agentId: string;
      reason: string;
      tags: string[];
      createdAt: number;
      items: ApproveItemSummary[];
      next_before: string | null;
    }
  | { status: "not_found" }
  | { status: "gone" };

export interface VaultBodyPreview {
  wrappedKey: string;
  body: SealedPayload;
}

export interface SubmitDecisionInput {
  requestId: string;
  decision: "approve" | "deny";
  items?: Array<{ id: string; itemKey: string }>;
  nowMs?: number;
}

export type SubmitDecisionResult =
  | { ok: true; decision: "approved"; itemCount: number }
  | { ok: true; decision: "denied" }
  | { ok: false; status: number; errorCode: string; message: string };

export interface VaultReleaseDoItem {
  id: string;
  created_at: number;
  tags: string[];
  content: {
    headers: ItemHeaders;
    forwarded_from: string | null;
    forwarded_date: string | null;
    text: string | null;
    html: string | null;
  };
  has_html: boolean;
  inline_candidates: InlineCandidateAttachment[];
  downloadable_attachments: DownloadableAttachment[];
  itemKeyB64Url: string | null;
}

export type VaultClaimResult =
  | { status: "approved"; items: VaultReleaseDoItem[] }
  | { status: "denied" }
  | { status: "pending"; request_id: string; expires_in_seconds: number }
  | { status: "expired" }
  | { status: "not_found" }
  | { status: "disabled" };

export type ItemsListEntry =
  | {
      id: string;
      collection: "inbox";
      tags: string[];
      created_at: number;
      attachment_count: number;
      metadata: ItemMetadata;
    }
  | {
      id: string;
      collection: "vault";
      tags: string[];
      created_at: number;
      attachment_count: number;
      wrappedKey: string;
      summary: SealedPayload;
    };

export interface ItemsListResult {
  agentsEnabled: boolean;
  items: ItemsListEntry[];
  next_before: string | null;
  tagsSummary: TagsListResult;
}

export interface ItemDeleteInfo {
  id: string;
  collection: Collection;
  attachmentCount: number;
}

export interface ItemsDeleteInfoResult {
  found: ItemDeleteInfo[];
  missingIds: string[];
}

export interface InboxBodyPreview {
  id: string;
  collection: "inbox";
  headers: ItemHeaders;
  forwarded_from: string | null;
  forwarded_date: string | null;
  text: string | null;
  text_source: "plain" | "html_stripped";
  has_html: boolean;
  attachments: AttachmentMetadata[];
}

export interface UpdateItemInput {
  id: string;
  tags?: string[];
  hasForwardedDate?: boolean;
  forwardedDate?: string | null;
  summary?: SealedPayload;
}

export type UpdateItemResult =
  | {
      ok: true;
      id: string;
      collection: "inbox";
      tags: string[];
      metadata: ItemMetadata;
      tagsSummary: TagsListResult;
    }
  | {
      ok: true;
      id: string;
      collection: "vault";
      tags: string[];
      wrappedKey: string;
      summary: SealedPayload;
      tagsSummary: TagsListResult;
    }
  | {
      ok: false;
      status: number;
      errorCode: string;
      message: string;
    };

export interface BulkTagsInput {
  ids: string[];
  add: string[];
  remove: string[];
}

export interface BulkTagsResult {
  updatedIds: string[];
  unchangedIds: string[];
  skippedMaxTagsIds: string[];
  missingIds: string[];
  tagsSummary: TagsListResult;
}

export interface BulkDeleteResult {
  deletedIds: string[];
  failedIds: string[];
  missingIds: string[];
  deferredIds: string[];
  tagsSummary: TagsListResult;
}
