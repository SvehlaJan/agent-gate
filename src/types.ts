import type { GateDO } from "./gate-do";

export type {
  AnonymizerContext,
  AnonymizerGlobalRules,
  AnonymizerOwnerConfig,
  AnonymizerProfileV1,
  AnonymizeResult,
  CustomPiiRule,
  ProfileValidationResult,
  RedactionSpan,
} from "./anonymizer";

export type Collection = "inbox" | "vault";

export type ItemKind = "email" | "document";

export type MarkdownStatus =
  | "ok"
  | "truncated"
  | "inline_text"
  | "no_text_layer"
  | "image_raw_only"
  | "unsupported"
  | "too_large"
  | "failed"
  | "skipped_budget";

export type EnvelopeAlg = "A256GCM" | "RSA-OAEP-256+A256GCM";

export type AccessRequestStatus = "pending" | "approved" | "denied";

export interface Env {
  GATE_DO: DurableObjectNamespace<GateDO>;
  BLOBS: R2Bucket;
  AI?: Ai;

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
  has_markdown?: boolean;
  markdown_status?: MarkdownStatus;
}

export interface AttachmentDescriptor extends AttachmentMetadata {
  blob_key: string;
  iv: string;
  markdown?: string | null;
  markdown_truncated?: boolean;
}

export interface ItemMetadata {
  kind?: ItemKind;
  from: string;
  forwarded_from: string | null;
  forwarded_date?: string | null;
  subject: string;
  date: string;
  markdown_status?: MarkdownStatus;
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
  kind?: ItemKind;
  headers: ItemHeaders;
  forwarded_from: string | null;
  forwarded_date?: string | null;
  text: string | null;
  html: string | null;
  markdown?: string | null;
  markdown_status?: MarkdownStatus;
  markdown_truncated?: boolean;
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

export interface SealedConfigEnvelope {
  v: 1;
  alg: "A256GCM";
  payload: SealedPayload;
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

export type AccessRequestKind = "vault" | "inbox_raw";

export type ReleaseMode = "markdown" | "raw";

export type InboxSortOrder = "date_desc" | "date_asc" | "ingested_desc";

export interface InboxCursorPayload {
  v: 1;
  sort: InboxSortOrder;
  key: number | null;
  id: string;
}

export interface VaultRequestParams {
  since?: string | null;
  until?: string | null;
}

export interface InboxRawRequestParams {
  ids: string[];
}

export interface CanonicalAttachment {
  index: number;
  filename: string;
  content_type: string;
  size: number;
  markdown_status?: MarkdownStatus;
  markdown?: string | null;
  markdown_truncated?: boolean;
  download_url?: string;
  expires_in_seconds?: number;
  single_use?: true;
}

export interface CanonicalItem {
  id: string;
  kind: ItemKind;
  date: string;
  ingested_at: string;
  tags: string[];
  sender: string | null;
  subject: string;
  markdown_status?: MarkdownStatus;
  match_snippet?: string;
  markdown?: string | null;
  markdown_truncated?: boolean;
  total_chars?: number;
  has_html?: boolean;
  html?: string | null;
  attachments: CanonicalAttachment[];
}

export interface TagsListResult {
  inbox: {
    total: number;
    oldest_date: string | null;
    newest_date: string | null;
    tags: Record<string, number>;
  };
  vault: {
    total: number;
    tags: Record<string, number>;
  };
}

export interface InboxCandidateQuery {
  tags?: string[];
  exclude_tags?: string[];
  kind?: ItemKind;
  since?: number;
  until?: number;
  sort?: InboxSortOrder;
  cursor?: { key: number | null; id: string };
  limit: number;
}

export interface InboxCandidateRow {
  id: string;
  created_at: number;
  effective_date_ms: number;
  tags: string[];
  metadata: ItemMetadata;
}

export interface InboxCandidateResult {
  rows: InboxCandidateRow[];
  has_more: boolean;
}

export interface SealedInboxBodyRow {
  id: string;
  created_at: number;
  effective_date_ms: number;
  tags: string[];
  metadata: ItemMetadata | null;
  body_json: string;
}

export interface SealedVaultBodyRow {
  id: string;
  created_at: number;
  tags: string[];
  summary_json: string | null;
  body_json: string;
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

export interface DownloadableSpec {
  index: number;
  filename: string;
  content_type: string;
  size: number;
  blob_key: string;
  iv: string;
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
      kind: "vault";
      requestId: string;
      agentId: string;
      reason: string;
      tags: string[];
      since: string | null;
      until: string | null;
      raw: boolean;
      createdAt: number;
      items: ApproveItemSummary[];
      next_before: string | null;
    }
  | {
      status: "ok";
      kind: "inbox_raw";
      requestId: string;
      agentId: string;
      reason: string;
      requestedIds: string[];
      createdAt: number;
    }
  | { status: "not_found" }
  | { status: "gone" };

export type PendingRequestMeta =
  | {
      status: "ok";
      requestId: string;
      agentId: string;
      kind: AccessRequestKind;
      includeRaw: boolean;
      requestParams: VaultRequestParams | InboxRawRequestParams | null;
      expiresAt: number;
    }
  | { status: "not_found" }
  | { status: "gone" }
  | { status: "disabled" };

export interface VaultBodyPreview {
  wrappedKey: string;
  body: SealedPayload;
}

export interface CommitReleaseItem {
  id: string;
  kind: ItemKind;
  date: string;
  ingested_at: string;
  tags: string[];
  sender: string | null;
  subject: string;
  markdown_status?: MarkdownStatus;
  markdown?: string | null;
  markdown_truncated?: boolean;
  has_html: boolean;
  html?: string | null;
  attachments: CanonicalAttachment[];
  downloadable_specs: DownloadableSpec[];
  itemKeyB64Url: string | null;
}

export interface CommitReleaseInput {
  requestId: string;
  kind: AccessRequestKind;
  releaseMode: ReleaseMode;
  items: CommitReleaseItem[];
  nowMs?: number;
}

export type SubmitDecisionResult =
  | { ok: true; decision: "approved"; itemCount: number }
  | { ok: true; decision: "denied" }
  | { ok: false; status: number; errorCode: string; message: string };

export type AccessClaimResult =
  | {
      status: "approved";
      kind: AccessRequestKind;
      release_mode: ReleaseMode;
      items: CanonicalItem[];
    }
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

export interface DeleteItemsResult {
  deletedIds: string[];
  missingIds: string[];
  tagsSummary: TagsListResult;
}

export interface InboxBodyPreview {
  id: string;
  collection: "inbox";
  kind?: ItemKind;
  headers: ItemHeaders;
  forwarded_from: string | null;
  forwarded_date: string | null;
  text: string | null;
  markdown?: string | null;
  markdown_status?: MarkdownStatus;
  text_source: "plain" | "html_stripped" | "markdown";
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
