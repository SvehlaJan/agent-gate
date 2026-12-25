import { DurableObject } from "cloudflare:workers";
import { LIMITS, parseConfig } from "./config";
import {
  fromBase64Url,
  importAesKey,
  openInboxBody,
  openVaultBody,
  openVaultSummary,
  toBase64Url,
} from "./crypto";
import { isInlineTextAttachment, stripHtmlToText } from "./ingest/forward";
import type {
  AppConfig,
  ApproveContextResult,
  ApproveItemSummary,
  BulkTagsInput,
  BulkTagsResult,
  Collection,
  DownloadableAttachment,
  DownloadTokenMeta,
  Env,
  InboxBodyPreview,
  InboxListItem,
  InboxListParams,
  InboxListResult,
  InboxReadDoItem,
  InboxReadDoResult,
  InlineCandidateAttachment,
  ItemContent,
  ItemDeleteInfo,
  ItemsDeleteInfoResult,
  ItemHeaders,
  ItemMetadata,
  ItemsListEntry,
  ItemsListResult,
  KdfParams,
  MintDownloadTokenInput,
  PublicDownloadMeta,
  PutItemInput,
  SealedBodyEnvelope,
  SealedSummaryEnvelope,
  SubmitDecisionInput,
  SubmitDecisionResult,
  TagsListResult,
  UpdateItemInput,
  UpdateItemResult,
  VaultBodyPreview,
  VaultClaimResult,
  VaultReleaseDoItem,
  WrappedPrivateKeyEnvelope,
} from "./types";

const encoder = new TextEncoder();
const HTML_STUB_MIN_TRIMMED_CHARS = 200;
const HOUR_MS = 60 * 60 * 1000;

interface DownloadTokenEntry extends DownloadTokenMeta {
  cancelKeepalive: () => void;
}

interface ReleaseItemEntry {
  id: string;
  created_at: number;
  tags: string[];
  headers: ItemHeaders;
  forwarded_from: string | null;
  forwarded_date: string | null;
  text: string | null;
  html: string | null;
  inline_candidates: InlineCandidateAttachment[];
  pending_downloads: InlineCandidateAttachment[];
  itemKeyRaw: Uint8Array;
}

interface ReleaseEntry {
  agentId: string;
  items: ReleaseItemEntry[];
  mintedDownloadUrls: Map<string, DownloadableAttachment[]>;
  overflowDownloadUrls: Map<string, DownloadableAttachment>;
  expiresAt: number;
  firstReadAt: number | null;
  cancelKeepalive: () => void;
}

interface AccessRequestRow extends Record<string, SqlStorageValue> {
  request_id: string;
  agent_id: string;
  reason: string;
  tags_json: string;
  include_html: number;
  status: string;
  created_at: number;
  expires_at: number;
}

interface VaultSummaryRow extends Record<string, SqlStorageValue> {
  id: string;
  created_at: number;
  tags_json: string;
  summary_json: string | null;
}

interface VaultBodyRow extends Record<string, SqlStorageValue> {
  id: string;
  created_at: number;
  tags_json: string;
  summary_json: string | null;
  body_json: string;
}

interface ItemRow extends Record<string, SqlStorageValue> {
  id: string;
  created_at: number;
  tags_json: string;
  metadata_json: string | null;
}

interface InboxReadRow extends Record<string, SqlStorageValue> {
  id: string;
  created_at: number;
  tags_json: string;
  metadata_json: string | null;
  body_json: string;
}

function sortedCounts(counts: Map<string, number>): Record<string, number> {
  const out: Record<string, number> = {};
  for (const key of [...counts.keys()].sort()) {
    out[key] = counts.get(key)!;
  }
  return out;
}

function isDuplicateMessageIdError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return (
    err.message.includes("UNIQUE constraint failed") &&
    err.message.includes("message_id_hmac")
  );
}

/**
 * Single SQLite-backed Durable Object holding the 4 metadata/body/approval/config
 * tables and ephemeral RAM-only state (docs/ARCHITECTURE.md §6).
 */
export class GateDO extends DurableObject<Env> {
  private readonly downloadTokens = new Map<string, DownloadTokenEntry>();
  private readonly errorAlertLastSent = new Map<string, number>();
  private readonly authFailures = new Map<
    string,
    { count: number; windowStart: number }
  >();
  private readonly releases = new Map<string, ReleaseEntry>();
  private readonly waiters = new Map<
    string,
    Set<(reason?: "disabled") => void>
  >();
  private readonly requestCreations = new Map<string, number[]>();
  private cachedConfig: AppConfig | null = null;
  private cachedInboxKey: CryptoKey | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.initSchema();
    });
  }

  private initSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS items (
        id               TEXT PRIMARY KEY,
        collection       TEXT NOT NULL,
        tags_json        TEXT NOT NULL,
        metadata_json    TEXT,
        summary_json     TEXT,
        message_id_hmac  TEXT NOT NULL UNIQUE,
        attachment_count INTEGER NOT NULL DEFAULT 0,
        created_at       INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_items_collection_id ON items (collection, id DESC);

      CREATE TABLE IF NOT EXISTS item_bodies (
        item_id   TEXT PRIMARY KEY,
        body_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS access_requests (
        request_id   TEXT PRIMARY KEY,
        agent_id     TEXT NOT NULL,
        reason       TEXT NOT NULL,
        tags_json    TEXT NOT NULL,
        include_html INTEGER NOT NULL DEFAULT 0,
        status       TEXT NOT NULL,
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_access_requests_expires ON access_requests (expires_at);

      CREATE TABLE IF NOT EXISTS config (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
  }

  private getConfig(): AppConfig {
    if (!this.cachedConfig) {
      this.cachedConfig = parseConfig(this.env);
    }
    return this.cachedConfig;
  }

  private async getInboxKey(): Promise<CryptoKey> {
    if (!this.cachedInboxKey) {
      this.cachedInboxKey = await importAesKey(this.getConfig().inboxKeyBytes, [
        "decrypt",
      ]);
    }
    return this.cachedInboxKey;
  }

  private cleanup(nowMs: number = Date.now()): void {
    this.ctx.storage.sql.exec(
      "DELETE FROM access_requests WHERE expires_at < ?",
      nowMs,
    );

    for (const [token, entry] of this.downloadTokens) {
      if (entry.expiresAt <= nowMs) {
        this.downloadTokens.delete(token);
        entry.itemKey?.fill(0);
        entry.cancelKeepalive();
      }
    }

    for (const [bucket, entry] of this.authFailures) {
      if (nowMs - entry.windowStart >= LIMITS.AUTH_FAILURE_WINDOW_MS) {
        this.authFailures.delete(bucket);
      }
    }

    for (const [requestId, entry] of this.releases) {
      if (entry.expiresAt <= nowMs) {
        this.disposeRelease(requestId, entry);
        this.ctx.storage.sql.exec(
          "DELETE FROM access_requests WHERE request_id = ?",
          requestId,
        );
      }
    }

    const hourCutoff = nowMs - HOUR_MS;
    for (const [agentId, timestamps] of this.requestCreations) {
      const kept = timestamps.filter((t) => t > hourCutoff);
      if (kept.length === 0) {
        this.requestCreations.delete(agentId);
      } else if (kept.length !== timestamps.length) {
        this.requestCreations.set(agentId, kept);
      }
    }
  }

  private disposeRelease(requestId: string, entry: ReleaseEntry): void {
    this.releases.delete(requestId);
    for (const item of entry.items) {
      item.itemKeyRaw.fill(0);
    }
    entry.cancelKeepalive();
  }

  private wipeReleases(): void {
    const entries = [...this.releases.entries()];
    this.releases.clear();
    for (const [, entry] of entries) {
      for (const item of entry.items) {
        item.itemKeyRaw.fill(0);
      }
      entry.cancelKeepalive();
    }
  }

  private wakeWaiters(requestId: string, reason?: "disabled"): void {
    const set = this.waiters.get(requestId);
    if (!set) return;
    this.waiters.delete(requestId);
    for (const notify of set) {
      notify(reason);
    }
  }

  private wakeAllWaiters(reason?: "disabled"): void {
    const allSets = [...this.waiters.values()];
    this.waiters.clear();
    for (const set of allSets) {
      for (const notify of set) {
        notify(reason);
      }
    }
  }

  private scheduleReleaseKeepalive(
    requestId: string,
    ttlMs: number,
  ): () => void {
    const effectiveTtlMs = Math.max(0, ttlMs);
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let resolveKeepalive!: () => void;
    const keepalive = new Promise<void>((resolve) => {
      resolveKeepalive = resolve;
    });

    const cancelKeepalive = () => {
      if (cancelled) return;
      cancelled = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      resolveKeepalive();
    };

    timer = setTimeout(() => {
      const current = this.releases.get(requestId);
      if (current && current.cancelKeepalive === cancelKeepalive) {
        this.releases.delete(requestId);
        for (const item of current.items) {
          item.itemKeyRaw.fill(0);
        }
        this.ctx.storage.sql.exec(
          "DELETE FROM access_requests WHERE request_id = ? AND status = 'approved'",
          requestId,
        );
      }
      cancelKeepalive();
    }, effectiveTtlMs);

    this.ctx.waitUntil(keepalive);
    return cancelKeepalive;
  }

  private getConfigValueSync(key: string): string | null {
    const rows = this.ctx.storage.sql
      .exec<{ value: string }>(
        "SELECT value FROM config WHERE key = ? LIMIT 1",
        key,
      )
      .toArray();
    return rows.length === 0 ? null : rows[0].value;
  }

  private isSetupCompletedSync(): boolean {
    return this.getConfigValueSync("setup_completed") === "true";
  }

  private isAgentsEnabledSync(): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ value: string }>(
        "SELECT value FROM config WHERE key = 'agents_enabled' LIMIT 1",
      )
      .toArray();
    return rows.length === 0 ? true : rows[0].value === "true";
  }

  private wipeDownloadTokens(): void {
    const entries = [...this.downloadTokens.values()];
    this.downloadTokens.clear();
    for (const entry of entries) {
      entry.itemKey?.fill(0);
      entry.cancelKeepalive();
    }
  }

  private mintDownloadTokenSync(
    meta: MintDownloadTokenInput,
    ttlMs?: number,
  ): { token: string; download_url: string; expires_in_seconds: number } {
    const { publicBaseUrl } = this.getConfig();
    const effectiveTtlMs = Math.max(0, ttlMs ?? LIMITS.DOWNLOAD_TOKEN_TTL_MS);
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);
    const token = toBase64Url(randomBytes);
    const expiresAt = Date.now() + effectiveTtlMs;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let resolveKeepalive!: () => void;
    const keepalive = new Promise<void>((resolve) => {
      resolveKeepalive = resolve;
    });

    const cancelKeepalive = () => {
      if (cancelled) return;
      cancelled = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      resolveKeepalive();
    };

    timer = setTimeout(() => {
      const current = this.downloadTokens.get(token);
      if (current && current.cancelKeepalive === cancelKeepalive) {
        this.downloadTokens.delete(token);
        current.itemKey?.fill(0);
      }
      cancelKeepalive();
    }, effectiveTtlMs);

    this.ctx.waitUntil(keepalive);

    this.downloadTokens.set(token, {
      ...meta,
      itemKey: meta.itemKey ? meta.itemKey.slice() : null,
      expiresAt,
      cancelKeepalive,
    });

    return {
      token,
      download_url: `${publicBaseUrl}/d/${token}`,
      expires_in_seconds: Math.max(0, Math.ceil(effectiveTtlMs / 1000)),
    };
  }

  async hasMessageId(messageIdHmac: string): Promise<boolean> {
    this.cleanup();
    const rows = this.ctx.storage.sql
      .exec<{ hit: number }>(
        "SELECT 1 AS hit FROM items WHERE message_id_hmac = ? LIMIT 1",
        messageIdHmac,
      )
      .toArray();
    return rows.length > 0;
  }

  async putItem(
    input: PutItemInput,
  ): Promise<{ ok: true } | { ok: false; errorCode: "duplicate_message_id" }> {
    this.cleanup();
    const metadataJson =
      input.collection === "inbox" && input.metadata !== null
        ? JSON.stringify(input.metadata)
        : null;
    const summaryJson =
      input.collection === "vault" && input.summary !== null
        ? JSON.stringify(input.summary)
        : null;
    const tagsJson = JSON.stringify(input.tags);
    const bodyJson = JSON.stringify(input.body);

    try {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(
          `INSERT INTO items (
            id, collection, tags_json, metadata_json, summary_json,
            message_id_hmac, attachment_count, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          input.id,
          input.collection,
          tagsJson,
          metadataJson,
          summaryJson,
          input.messageIdHmac,
          input.attachmentCount,
          input.createdAt,
        );
        this.ctx.storage.sql.exec(
          "INSERT INTO item_bodies (item_id, body_json) VALUES (?, ?)",
          input.id,
          bodyJson,
        );
      });
      return { ok: true };
    } catch (err) {
      if (isDuplicateMessageIdError(err)) {
        return { ok: false, errorCode: "duplicate_message_id" };
      }
      throw err;
    }
  }

  async isAgentsEnabled(): Promise<boolean> {
    this.cleanup();
    return this.isAgentsEnabledSync();
  }

  async setAgentsEnabled(enabled: boolean): Promise<void> {
    this.cleanup();
    this.ctx.storage.sql.exec(
      `INSERT INTO config (key, value) VALUES ('agents_enabled', ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      enabled ? "true" : "false",
    );
    if (!enabled) {
      this.wipeDownloadTokens();
      this.wipeReleases();
      this.wakeAllWaiters("disabled");
    }
  }

  private computeTagsListSync(): TagsListResult {
    const cursor = this.ctx.storage.sql.exec<{
      collection: string;
      tags_json: string;
    }>("SELECT collection, tags_json FROM items");

    let inboxTotal = 0;
    let vaultTotal = 0;
    const inboxTags = new Map<string, number>();
    const vaultTags = new Map<string, number>();

    for (const row of cursor) {
      const target =
        row.collection === "inbox"
          ? inboxTags
          : row.collection === "vault"
            ? vaultTags
            : null;
      if (!target) continue;

      if (row.collection === "inbox") inboxTotal++;
      else vaultTotal++;

      const tags = JSON.parse(row.tags_json) as string[];
      const seen = new Set<string>();
      for (const tag of tags) {
        if (seen.has(tag)) continue;
        seen.add(tag);
        target.set(tag, (target.get(tag) ?? 0) + 1);
      }
    }

    return {
      inbox: { total: inboxTotal, tags: sortedCounts(inboxTags) },
      vault: { total: vaultTotal, tags: sortedCounts(vaultTags) },
    };
  }

  async tagsList(): Promise<TagsListResult> {
    this.cleanup();
    return this.computeTagsListSync();
  }

  async inboxList(params: InboxListParams = {}): Promise<InboxListResult> {
    this.cleanup();

    const rawLimit =
      typeof params.limit === "number" && Number.isFinite(params.limit)
        ? params.limit
        : LIMITS.INBOX_LIST_DEFAULT_LIMIT;
    const limit = Math.min(
      LIMITS.INBOX_LIST_MAX_LIMIT,
      Math.max(1, Math.trunc(rawLimit)),
    );

    const conditions: string[] = ["collection = 'inbox'"];
    const bindings: SqlStorageValue[] = [];

    if (params.before !== undefined) {
      conditions.push("id < ?");
      bindings.push(params.before);
    }
    if (params.after !== undefined) {
      conditions.push("id > ?");
      bindings.push(params.after);
    }
    if (params.has_attachments === true) {
      conditions.push("attachment_count > 0");
    } else if (params.has_attachments === false) {
      conditions.push("attachment_count = 0");
    }

    const sql = `SELECT id, created_at, tags_json, metadata_json
      FROM items
      WHERE ${conditions.join(" AND ")}
      ORDER BY id DESC`;

    const tagSet =
      params.tags && params.tags.length > 0
        ? new Set(params.tags.map((t) => t.toLowerCase()))
        : null;
    const fromNeedle = params.from ? params.from.toLowerCase() : null;
    const qNeedle = params.q ? params.q.toLowerCase() : null;

    const items: InboxListItem[] = [];
    let hasMore = false;

    for (const row of this.ctx.storage.sql.exec<ItemRow>(sql, ...bindings)) {
      if (row.metadata_json === null) continue;
      const tags = JSON.parse(row.tags_json) as string[];
      if (tagSet && !tags.some((t) => tagSet.has(t.toLowerCase()))) {
        continue;
      }

      const metadata = JSON.parse(row.metadata_json) as ItemMetadata;
      // Filter since/until on effective original date (forwarded_date ?? created_at).
      if (params.since !== undefined || params.until !== undefined) {
        const parsedFwd = metadata.forwarded_date
          ? Date.parse(metadata.forwarded_date)
          : Number.NaN;
        const effectiveMs = Number.isFinite(parsedFwd)
          ? parsedFwd
          : row.created_at;
        if (params.since !== undefined && effectiveMs < params.since) continue;
        if (params.until !== undefined && effectiveMs > params.until) continue;
      }

      if (fromNeedle !== null) {
        const matchForwarded =
          metadata.forwarded_from?.toLowerCase().includes(fromNeedle) ?? false;
        const matchFrom = metadata.from.toLowerCase().includes(fromNeedle);
        if (!matchForwarded && !matchFrom) continue;
      }

      if (qNeedle !== null) {
        const matchSubject = metadata.subject.toLowerCase().includes(qNeedle);
        const matchFilename = metadata.attachments.some((att) =>
          att.filename.toLowerCase().includes(qNeedle),
        );
        if (!matchSubject && !matchFilename) continue;
      }

      items.push({
        id: row.id,
        created_at: row.created_at,
        tags,
        metadata,
      });

      if (items.length > limit) {
        items.pop();
        hasMore = true;
        break;
      }
    }

    return {
      items,
      next_before: hasMore ? items[items.length - 1].id : null,
    };
  }

  async inboxRead(params: {
    agentId: string;
    ids: string[];
    include_html?: boolean;
  }): Promise<InboxReadDoResult> {
    this.cleanup();

    if (params.ids.length > LIMITS.INBOX_READ_MAX_IDS) {
      throw new RangeError(
        `Too many IDs: maximum is ${LIMITS.INBOX_READ_MAX_IDS}`,
      );
    }

    if (!this.isAgentsEnabledSync()) {
      return { disabled: true, items: [], missing: [], truncated: [] };
    }

    const uniqueIds: string[] = [];
    const seen = new Set<string>();
    for (const id of params.ids) {
      if (!seen.has(id)) {
        seen.add(id);
        uniqueIds.push(id);
      }
    }

    const items: InboxReadDoItem[] = [];
    const missing: string[] = [];
    const truncated: string[] = [];

    if (uniqueIds.length === 0) {
      return { items, missing, truncated };
    }

    const inboxKey = await this.getInboxKey();
    let cumulativeBytes = 0;

    interface StagedInboxItem {
      item: InboxReadDoItem;
      pendingDownloads: InlineCandidateAttachment[];
    }
    const staged: StagedInboxItem[] = [];

    for (const id of uniqueIds) {
      const rows = this.ctx.storage.sql
        .exec<InboxReadRow>(
          `SELECT i.id, i.created_at, i.tags_json, i.metadata_json, b.body_json
           FROM items i
           JOIN item_bodies b ON b.item_id = i.id
           WHERE i.id = ? AND i.collection = 'inbox'
           LIMIT 1`,
          id,
        )
        .toArray();

      if (rows.length === 0) {
        missing.push(id);
        continue;
      }

      const row = rows[0];
      const metadata = row.metadata_json
        ? (JSON.parse(row.metadata_json) as ItemMetadata)
        : null;
      const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
      const contentJson = await openInboxBody(inboxKey, row.id, envelope);
      const content = JSON.parse(contentJson) as ItemContent;
      const effectiveForwardedDate =
        metadata && "forwarded_date" in metadata
          ? (metadata.forwarded_date ?? null)
          : (content.forwarded_date ?? null);

      const rawText = content.text;
      const rawHtml = content.html;
      const hasNonEmptyHtml = rawHtml !== null && rawHtml.trim().length > 0;
      const omitHtml =
        !params.include_html &&
        rawText !== null &&
        rawText.trim().length >= HTML_STUB_MIN_TRIMMED_CHARS;
      const deliveredHtml = omitHtml ? null : rawHtml;
      const hasHtml = omitHtml && hasNonEmptyHtml;

      const itemBytes =
        encoder.encode(rawText ?? "").byteLength +
        encoder.encode(deliveredHtml ?? "").byteLength +
        encoder.encode(JSON.stringify(content.headers)).byteLength +
        encoder.encode(content.forwarded_from ?? "").byteLength;

      if (cumulativeBytes + itemBytes > LIMITS.INBOX_READ_MAX_TEXT_BYTES) {
        truncated.push(row.id);
        continue;
      }
      cumulativeBytes += itemBytes;

      const inlineCandidates: InlineCandidateAttachment[] = [];
      const pendingDownloads: InlineCandidateAttachment[] = [];

      for (const att of content.attachments) {
        const descriptor: InlineCandidateAttachment = {
          index: att.index,
          filename: att.filename,
          content_type: att.content_type,
          size: att.size,
          blob_key: att.blob_key,
          iv: att.iv,
        };
        if (isInlineTextAttachment(att)) {
          inlineCandidates.push(descriptor);
        } else {
          pendingDownloads.push(descriptor);
        }
      }

      staged.push({
        item: {
          id: row.id,
          created_at: row.created_at,
          tags: JSON.parse(row.tags_json) as string[],
          content: {
            headers: content.headers,
            forwarded_from: content.forwarded_from,
            forwarded_date: effectiveForwardedDate,
            text: rawText,
            html: deliveredHtml,
          },
          has_html: hasHtml,
          inline_candidates: inlineCandidates,
          downloadable_attachments: [],
        },
        pendingDownloads,
      });
    }

    // Re-check Kill Switch synchronously after all awaits before minting any tokens
    if (!this.isAgentsEnabledSync()) {
      return { disabled: true, items: [], missing: [], truncated: [] };
    }

    for (const entry of staged) {
      const downloadableAttachments: DownloadableAttachment[] = [];
      for (const att of entry.pendingDownloads) {
        const minted = this.mintDownloadTokenSync({
          agentId: params.agentId,
          collection: "inbox",
          blobKey: att.blob_key,
          itemKey: null,
          iv: att.iv,
          itemId: entry.item.id,
          attIndex: att.index,
          filename: att.filename,
          contentType: att.content_type,
          size: att.size,
        });
        downloadableAttachments.push({
          index: att.index,
          filename: att.filename,
          content_type: att.content_type,
          size: att.size,
          download_url: minted.download_url,
          expires_in_seconds: minted.expires_in_seconds,
          single_use: true,
        });
      }
      entry.item.downloadable_attachments = downloadableAttachments;
      items.push(entry.item);
    }

    return { items, missing, truncated };
  }

  async mintDownloadToken(
    meta: MintDownloadTokenInput,
    ttlMs?: number,
  ): Promise<{ token: string; download_url: string; expires_in_seconds: number }> {
    this.cleanup();
    if (!this.isAgentsEnabledSync()) {
      throw new Error("Agents are disabled");
    }
    return this.mintDownloadTokenSync(meta, ttlMs);
  }

  async claimDownloadToken(
    token: string,
    nowMs?: number,
  ): Promise<
    | { status: "ok"; meta: PublicDownloadMeta }
    | { status: "not_found" }
    | { status: "disabled" }
  > {
    this.cleanup(nowMs ?? Date.now());
    if (!this.isAgentsEnabledSync()) {
      return { status: "disabled" };
    }
    const entry = this.downloadTokens.get(token);
    if (!entry) {
      return { status: "not_found" };
    }

    this.downloadTokens.delete(token);
    entry.cancelKeepalive();
    const itemKey = entry.itemKey ? toBase64Url(entry.itemKey) : null;
    entry.itemKey?.fill(0);

    return {
      status: "ok",
      meta: {
        agentId: entry.agentId,
        collection: entry.collection,
        blobKey: entry.blobKey,
        itemKey,
        iv: entry.iv,
        itemId: entry.itemId,
        attIndex: entry.attIndex,
        filename: entry.filename,
        contentType: entry.contentType,
        size: entry.size,
      },
    };
  }

  async shouldSendErrorAlert(
    errorKey: string,
    nowMs: number = Date.now(),
  ): Promise<boolean> {
    this.cleanup();
    for (const [key, sentAt] of this.errorAlertLastSent) {
      if (nowMs - sentAt >= LIMITS.ERROR_ALERT_THROTTLE_MS) {
        this.errorAlertLastSent.delete(key);
      }
    }

    const lastSent = this.errorAlertLastSent.get(errorKey);
    if (
      lastSent !== undefined &&
      nowMs - lastSent < LIMITS.ERROR_ALERT_THROTTLE_MS
    ) {
      return false;
    }

    this.errorAlertLastSent.set(errorKey, nowMs);
    return true;
  }

  async isSetupCompleted(): Promise<boolean> {
    this.cleanup();
    return this.isSetupCompletedSync();
  }

  async getVaultPublicKeyJwk(): Promise<JsonWebKey | null> {
    this.cleanup();
    if (!this.isSetupCompletedSync()) return null;
    const raw = this.getConfigValueSync("public_key_jwk");
    return raw ? (JSON.parse(raw) as JsonWebKey) : null;
  }

  async getKdfParams(): Promise<KdfParams | null> {
    this.cleanup();
    if (!this.isSetupCompletedSync()) return null;
    const raw = this.getConfigValueSync("kdf_params_json");
    return raw ? (JSON.parse(raw) as KdfParams) : null;
  }

  async getAuthConfig(): Promise<{
    authKeyHash: string;
    wrappedPrivateKey: WrappedPrivateKeyEnvelope;
  } | null> {
    this.cleanup();
    if (!this.isSetupCompletedSync()) return null;
    const authKeyHash = this.getConfigValueSync("auth_key_hash");
    const rawWrapped = this.getConfigValueSync("wrapped_private_key_json");
    if (!authKeyHash || !rawWrapped) return null;
    return {
      authKeyHash,
      wrappedPrivateKey: JSON.parse(rawWrapped) as WrappedPrivateKeyEnvelope,
    };
  }

  async completeSetup(input: {
    publicKeyJwk: JsonWebKey;
    kdfParams: KdfParams;
    authKeyHash: string;
    wrappedPrivateKey: WrappedPrivateKeyEnvelope;
  }): Promise<{ ok: true } | { ok: false; errorCode: "already_setup" }> {
    this.cleanup();
    let alreadySetup = false;
    this.ctx.storage.transactionSync(() => {
      if (this.isSetupCompletedSync()) {
        alreadySetup = true;
        return;
      }
      const upsert = (key: string, value: string) => {
        this.ctx.storage.sql.exec(
          `INSERT INTO config (key, value) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
          key,
          value,
        );
      };
      upsert("public_key_jwk", JSON.stringify(input.publicKeyJwk));
      upsert("kdf_params_json", JSON.stringify(input.kdfParams));
      upsert("auth_key_hash", input.authKeyHash);
      upsert(
        "wrapped_private_key_json",
        JSON.stringify(input.wrappedPrivateKey),
      );
      upsert("setup_completed", "true");
    });
    if (alreadySetup) {
      return { ok: false, errorCode: "already_setup" };
    }
    return { ok: true };
  }

  async isAuthRateLimited(
    ipBucket: string,
    nowMs: number = Date.now(),
  ): Promise<boolean> {
    this.cleanup(nowMs);
    const entry = this.authFailures.get(ipBucket);
    if (!entry) return false;
    if (nowMs - entry.windowStart >= LIMITS.AUTH_FAILURE_WINDOW_MS) {
      this.authFailures.delete(ipBucket);
      return false;
    }
    return entry.count >= LIMITS.AUTH_FAILURE_LIMIT;
  }

  async recordAuthFailure(
    ipBucket: string,
    nowMs: number = Date.now(),
  ): Promise<{ count: number; locked: boolean }> {
    this.cleanup(nowMs);
    const existing = this.authFailures.get(ipBucket);
    if (
      existing &&
      nowMs - existing.windowStart < LIMITS.AUTH_FAILURE_WINDOW_MS
    ) {
      const next = {
        count: existing.count + 1,
        windowStart: existing.windowStart,
      };
      // Refresh insertion order for LRU eviction.
      this.authFailures.delete(ipBucket);
      this.authFailures.set(ipBucket, next);
      return {
        count: next.count,
        locked: next.count >= LIMITS.AUTH_FAILURE_LIMIT,
      };
    }

    if (this.authFailures.size >= LIMITS.AUTH_FAILURE_MAX_BUCKETS) {
      for (const [k, v] of this.authFailures) {
        if (nowMs - v.windowStart >= LIMITS.AUTH_FAILURE_WINDOW_MS) {
          this.authFailures.delete(k);
        }
      }
      if (this.authFailures.size >= LIMITS.AUTH_FAILURE_MAX_BUCKETS) {
        const oldestKey = this.authFailures.keys().next().value;
        if (oldestKey !== undefined) {
          this.authFailures.delete(oldestKey);
        }
      }
    }

    this.authFailures.set(ipBucket, { count: 1, windowStart: nowMs });
    return { count: 1, locked: 1 >= LIMITS.AUTH_FAILURE_LIMIT };
  }

  async clearAuthFailure(ipBucket: string): Promise<void> {
    this.authFailures.delete(ipBucket);
  }

  async createAccessRequest(input: {
    agentId: string;
    reason: string;
    tags: string[];
    includeHtml: boolean;
    nowMs?: number;
  }): Promise<
    | { ok: true; requestId: string; expiresAt: number }
    | { ok: false; errorCode: string; message: string; hint: string }
  > {
    const now = input.nowMs ?? Date.now();
    this.cleanup(now);

    if (!this.isAgentsEnabledSync()) {
      return {
        ok: false,
        errorCode: "agents_disabled",
        message: "Agents are disabled.",
        hint: "Ask the owner to re-enable agents on /items.",
      };
    }

    if (!this.isSetupCompletedSync()) {
      return {
        ok: false,
        errorCode: "vault_not_configured",
        message: "Vault is not configured yet.",
        hint: "Complete /setup first before calling vault_request.",
      };
    }

    const agentPending = this.ctx.storage.sql
      .exec<{ c: number }>(
        "SELECT COUNT(*) AS c FROM access_requests WHERE agent_id = ? AND status = 'pending' AND expires_at >= ?",
        input.agentId,
        now,
      )
      .toArray()[0]?.c ?? 0;
    if (agentPending >= LIMITS.MAX_PENDING_PER_AGENT) {
      return {
        ok: false,
        errorCode: "too_many_pending_agent",
        message: `Agent already has ${LIMITS.MAX_PENDING_PER_AGENT} pending vault requests.`,
        hint: "Wait for an existing request to resolve via vault_result instead of creating a new one.",
      };
    }

    const globalPending = this.ctx.storage.sql
      .exec<{ c: number }>(
        "SELECT COUNT(*) AS c FROM access_requests WHERE status = 'pending' AND expires_at >= ?",
        now,
      )
      .toArray()[0]?.c ?? 0;
    if (globalPending >= LIMITS.MAX_PENDING_GLOBAL) {
      return {
        ok: false,
        errorCode: "too_many_pending_global",
        message: `Maximum global pending vault requests (${LIMITS.MAX_PENDING_GLOBAL}) reached.`,
        hint: "Wait for pending requests to be reviewed before retrying.",
      };
    }

    const recent = this.requestCreations.get(input.agentId) ?? [];
    if (recent.length >= LIMITS.MAX_REQUESTS_PER_AGENT_HOUR) {
      return {
        ok: false,
        errorCode: "rate_limited_agent",
        message: `Hourly vault request limit (${LIMITS.MAX_REQUESTS_PER_AGENT_HOUR}/hour) reached.`,
        hint: "Pause and ask the owner before issuing further requests.",
      };
    }

    const idBytes = new Uint8Array(16);
    crypto.getRandomValues(idBytes);
    const requestId = toBase64Url(idBytes);
    const expiresAt = now + LIMITS.REQUEST_TTL_MS;

    this.ctx.storage.sql.exec(
      `INSERT INTO access_requests (
        request_id, agent_id, reason, tags_json, include_html,
        status, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`,
      requestId,
      input.agentId,
      input.reason,
      JSON.stringify(input.tags),
      input.includeHtml ? 1 : 0,
      now,
      expiresAt,
    );

    recent.push(now);
    this.requestCreations.set(input.agentId, recent);

    return { ok: true, requestId, expiresAt };
  }

  async rollbackAccessRequest(
    requestId: string,
    agentId: string,
  ): Promise<void> {
    this.ctx.storage.sql.exec(
      "DELETE FROM access_requests WHERE request_id = ? AND agent_id = ?",
      requestId,
      agentId,
    );
    const recent = this.requestCreations.get(agentId);
    if (recent && recent.length > 0) {
      recent.pop();
      if (recent.length === 0) {
        this.requestCreations.delete(agentId);
      }
    }
  }

  async getApproveContext(params: {
    requestId: string;
    all?: boolean;
    before?: string;
    nowMs?: number;
  }): Promise<ApproveContextResult> {
    const now = params.nowMs ?? Date.now();
    this.cleanup(now);

    const rows = this.ctx.storage.sql
      .exec<AccessRequestRow>(
        `SELECT request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at
         FROM access_requests WHERE request_id = ? LIMIT 1`,
        params.requestId,
      )
      .toArray();
    if (rows.length === 0) {
      return { status: "not_found" };
    }
    const reqRow = rows[0];
    if (reqRow.status !== "pending" || reqRow.expires_at <= now) {
      return { status: "gone" };
    }

    const requestTags = JSON.parse(reqRow.tags_json) as string[];
    const filterByTags = !params.all && requestTags.length > 0;
    const tagSet = filterByTags
      ? new Set(requestTags.map((t) => t.toLowerCase()))
      : null;

    // Reads items ONLY (never touches item_bodies).
    const conditions = ["collection = 'vault'"];
    const bindings: SqlStorageValue[] = [];
    if (params.before !== undefined) {
      conditions.push("id < ?");
      bindings.push(params.before);
    }

    const sql = `SELECT id, created_at, tags_json, summary_json
      FROM items
      WHERE ${conditions.join(" AND ")}
      ORDER BY id DESC`;

    const items: ApproveItemSummary[] = [];
    let hasMore = false;
    for (const row of this.ctx.storage.sql.exec<VaultSummaryRow>(
      sql,
      ...bindings,
    )) {
      if (row.summary_json === null) continue;
      const tags = JSON.parse(row.tags_json) as string[];
      if (tagSet && !tags.some((t) => tagSet.has(t.toLowerCase()))) {
        continue;
      }
      const envObj = JSON.parse(row.summary_json) as SealedSummaryEnvelope;
      items.push({
        id: row.id,
        tags,
        created_at: row.created_at,
        wrappedKey: envObj.wrappedKey,
        summary: envObj.summary,
      });
      if (items.length > LIMITS.APPROVE_PAGE_SIZE) {
        items.pop();
        hasMore = true;
        break;
      }
    }

    return {
      status: "ok",
      requestId: reqRow.request_id,
      agentId: reqRow.agent_id,
      reason: reqRow.reason,
      tags: requestTags,
      createdAt: reqRow.created_at,
      items,
      next_before: hasMore ? items[items.length - 1].id : null,
    };
  }

  async getVaultItemBody(itemId: string): Promise<VaultBodyPreview | null> {
    this.cleanup();
    const rows = this.ctx.storage.sql
      .exec<{ summary_json: string | null; body_json: string }>(
        `SELECT i.summary_json, b.body_json
         FROM items i
         JOIN item_bodies b ON b.item_id = i.id
         WHERE i.id = ? AND i.collection = 'vault'
         LIMIT 1`,
        itemId,
      )
      .toArray();
    if (rows.length === 0 || rows[0].summary_json === null) {
      return null;
    }
    const summaryEnv = JSON.parse(
      rows[0].summary_json,
    ) as SealedSummaryEnvelope;
    const bodyEnv = JSON.parse(rows[0].body_json) as SealedBodyEnvelope;
    return {
      wrappedKey: summaryEnv.wrappedKey,
      body: bodyEnv.body,
    };
  }

  async submitDecision(
    params: SubmitDecisionInput,
  ): Promise<SubmitDecisionResult> {
    const now = params.nowMs ?? Date.now();
    this.cleanup(now);

    const rows = this.ctx.storage.sql
      .exec<AccessRequestRow>(
        `SELECT request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at
         FROM access_requests WHERE request_id = ? LIMIT 1`,
        params.requestId,
      )
      .toArray();
    if (rows.length === 0) {
      return {
        ok: false,
        status: 404,
        errorCode: "not_found",
        message: "Access request not found",
      };
    }
    const reqRow = rows[0];
    if (reqRow.status !== "pending" || reqRow.expires_at <= now) {
      return {
        ok: false,
        status: 410,
        errorCode: "already_resolved",
        message: "Access request is no longer pending",
      };
    }

    if (params.decision === "deny") {
      this.ctx.storage.sql.exec(
        "UPDATE access_requests SET status = 'denied', expires_at = ? WHERE request_id = ?",
        now + LIMITS.RELEASE_TTL_MS,
        params.requestId,
      );
      this.wakeWaiters(params.requestId);
      return { ok: true, decision: "denied" };
    }

    if (!this.isAgentsEnabledSync()) {
      return {
        ok: false,
        status: 403,
        errorCode: "agents_disabled",
        message: "Agents are disabled",
      };
    }

    const submitted = params.items;
    if (!Array.isArray(submitted) || submitted.length === 0) {
      return {
        ok: false,
        status: 400,
        errorCode: "empty_selection",
        message: "Select at least one vault item to approve",
      };
    }
    if (submitted.length > LIMITS.MAX_RELEASE_ITEMS) {
      return {
        ok: false,
        status: 400,
        errorCode: "too_many_items",
        message: `At most ${LIMITS.MAX_RELEASE_ITEMS} items may be approved per request`,
      };
    }

    const seenIds = new Set<string>();
    const releaseItems: ReleaseItemEntry[] = [];
    let totalTextBytes = 0;
    let committed = false;

    try {
      for (const entry of submitted) {
        if (
          !entry ||
          typeof entry.id !== "string" ||
          !entry.id.trim() ||
          typeof entry.itemKey !== "string"
        ) {
          return {
            ok: false,
            status: 400,
            errorCode: "invalid_item",
            message: "Each item must include a valid id and base64url itemKey",
          };
        }
        if (seenIds.has(entry.id)) {
          return {
            ok: false,
            status: 400,
            errorCode: "duplicate_item",
            message: "Duplicate item IDs are not allowed",
          };
        }
        seenIds.add(entry.id);

        let itemKeyRaw: Uint8Array;
        try {
          itemKeyRaw = fromBase64Url(entry.itemKey);
        } catch {
          return {
            ok: false,
            status: 400,
            errorCode: "invalid_item_key",
            message: "itemKey is not valid base64url",
          };
        }
        if (itemKeyRaw.byteLength !== 32) {
          itemKeyRaw.fill(0);
          return {
            ok: false,
            status: 400,
            errorCode: "invalid_item_key",
            message: "itemKey must be exactly 32 bytes",
          };
        }

        const itemRows = this.ctx.storage.sql
          .exec<VaultBodyRow>(
            `SELECT i.id, i.created_at, i.tags_json, i.summary_json, b.body_json
             FROM items i
             JOIN item_bodies b ON b.item_id = i.id
             WHERE i.id = ? AND i.collection = 'vault'
             LIMIT 1`,
            entry.id,
          )
          .toArray();
        if (itemRows.length === 0) {
          itemKeyRaw.fill(0);
          return {
            ok: false,
            status: 400,
            errorCode: "invalid_item",
            message: "Selected item does not exist in vault",
          };
        }

        const row = itemRows[0];
        let content: ItemContent;
        let effectiveForwardedDate: string | null = null;
        try {
          const aesKey = await importAesKey(itemKeyRaw, ["decrypt"]);
          const bodyEnv = JSON.parse(row.body_json) as SealedBodyEnvelope;
          const contentJson = await openVaultBody(aesKey, row.id, bodyEnv);
          content = JSON.parse(contentJson) as ItemContent;
          effectiveForwardedDate = content.forwarded_date ?? null;
          // Overlay edited forwarded_date from summary_json without rewriting item_bodies.
          if (row.summary_json !== null) {
            try {
              const sumEnv = JSON.parse(row.summary_json) as SealedSummaryEnvelope;
              const sumJson = await openVaultSummary(aesKey, row.id, sumEnv);
              const sumObj = JSON.parse(sumJson) as ItemMetadata;
              if (sumObj && "forwarded_date" in sumObj) {
                effectiveForwardedDate = sumObj.forwarded_date ?? null;
              }
            } catch {
              // Keep body forwarded_date if summary_json is corrupted or unreadable.
            }
          }
        } catch {
          itemKeyRaw.fill(0);
          return {
            ok: false,
            status: 400,
            errorCode: "invalid_item_key",
            message: "Submitted itemKey failed to decrypt vault item body",
          };
        }

        const itemTextBytes =
          encoder.encode(content.text ?? "").byteLength +
          encoder.encode(content.html ?? "").byteLength +
          encoder.encode(JSON.stringify(content.headers)).byteLength +
          encoder.encode(content.forwarded_from ?? "").byteLength;
        totalTextBytes += itemTextBytes;
        if (totalTextBytes > LIMITS.MAX_RELEASE_TEXT_BYTES) {
          itemKeyRaw.fill(0);
          return {
            ok: false,
            status: 400,
            errorCode: "release_too_large",
            message: "Approved text bodies exceed the 2 MB release limit",
          };
        }

        const inlineCandidates: InlineCandidateAttachment[] = [];
        const pendingDownloads: InlineCandidateAttachment[] = [];
        for (const att of content.attachments) {
          const desc: InlineCandidateAttachment = {
            index: att.index,
            filename: att.filename,
            content_type: att.content_type,
            size: att.size,
            blob_key: att.blob_key,
            iv: att.iv,
          };
          if (isInlineTextAttachment(att)) {
            inlineCandidates.push(desc);
          } else {
            pendingDownloads.push(desc);
          }
        }

        releaseItems.push({
          id: row.id,
          created_at: row.created_at,
          tags: JSON.parse(row.tags_json) as string[],
          headers: content.headers,
          forwarded_from: content.forwarded_from,
          forwarded_date: effectiveForwardedDate,
          text: content.text,
          html: content.html,
          inline_candidates: inlineCandidates,
          pending_downloads: pendingDownloads,
          itemKeyRaw,
        });
      }

      // Re-check request status and Kill Switch synchronously after all awaits before committing.
      const checkNow = params.nowMs ?? Date.now();
      if (!this.isAgentsEnabledSync()) {
        return {
          ok: false,
          status: 403,
          errorCode: "agents_disabled",
          message: "Agents are disabled",
        };
      }
      const recheck = this.ctx.storage.sql
        .exec<{ status: string; expires_at: number }>(
          "SELECT status, expires_at FROM access_requests WHERE request_id = ? LIMIT 1",
          params.requestId,
        )
        .toArray();
      if (
        recheck.length === 0 ||
        recheck[0].status !== "pending" ||
        recheck[0].expires_at <= checkNow
      ) {
        return {
          ok: false,
          status: 410,
          errorCode: "already_resolved",
          message: "Access request is no longer pending",
        };
      }

      const expiresAt = checkNow + LIMITS.RELEASE_TTL_MS;
      const cancelKeepalive = this.scheduleReleaseKeepalive(
        params.requestId,
        LIMITS.RELEASE_TTL_MS,
      );

      this.releases.set(params.requestId, {
        agentId: reqRow.agent_id,
        items: releaseItems,
        mintedDownloadUrls: new Map(),
        overflowDownloadUrls: new Map(),
        expiresAt,
        firstReadAt: null,
        cancelKeepalive,
      });

      this.ctx.storage.sql.exec(
        "UPDATE access_requests SET status = 'approved', expires_at = ? WHERE request_id = ?",
        expiresAt,
        params.requestId,
      );
      committed = true;

      this.wakeWaiters(params.requestId);
      return {
        ok: true,
        decision: "approved",
        itemCount: releaseItems.length,
      };
    } finally {
      if (!committed) {
        for (const it of releaseItems) it.itemKeyRaw.fill(0);
        releaseItems.length = 0;
      }
    }
  }

  private claimReleaseSync(params: {
    requestId: string;
    agentId: string;
    includeHtml?: boolean;
    nowMs?: number;
  }): VaultClaimResult {
    const now = params.nowMs ?? Date.now();

    if (!this.isAgentsEnabledSync()) {
      this.cleanup(now);
      return { status: "disabled" };
    }

    // Check target request row before bulk cleanup so the first caller after expiry receives "expired".
    const rows = this.ctx.storage.sql
      .exec<AccessRequestRow>(
        `SELECT request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at
         FROM access_requests WHERE request_id = ? LIMIT 1`,
        params.requestId,
      )
      .toArray();
    if (rows.length === 0 || rows[0].agent_id !== params.agentId) {
      this.cleanup(now);
      return { status: "not_found" };
    }

    const row = rows[0];
    if (row.expires_at <= now) {
      const stale = this.releases.get(params.requestId);
      if (stale) this.disposeRelease(params.requestId, stale);
      this.ctx.storage.sql.exec(
        "DELETE FROM access_requests WHERE request_id = ?",
        params.requestId,
      );
      this.cleanup(now);
      return { status: "expired" };
    }

    this.cleanup(now);

    if (row.status === "pending") {
      return {
        status: "pending",
        request_id: row.request_id,
        expires_in_seconds: Math.max(0, Math.ceil((row.expires_at - now) / 1000)),
      };
    }

    if (row.status === "denied") {
      this.ctx.storage.sql.exec(
        "DELETE FROM access_requests WHERE request_id = ?",
        params.requestId,
      );
      return { status: "denied" };
    }

    // status === 'approved'
    const release = this.releases.get(params.requestId);
    if (
      !release ||
      release.agentId !== params.agentId ||
      release.expiresAt <= now
    ) {
      if (release) this.disposeRelease(params.requestId, release);
      this.ctx.storage.sql.exec(
        "DELETE FROM access_requests WHERE request_id = ?",
        params.requestId,
      );
      return { status: "expired" };
    }

    if (release.firstReadAt === null) {
      release.firstReadAt = now;
      release.expiresAt = Math.min(
        now + LIMITS.REDELIVERY_GRACE_MS,
        release.expiresAt,
      );
      release.cancelKeepalive();
      release.cancelKeepalive = this.scheduleReleaseKeepalive(
        params.requestId,
        Math.max(0, release.expiresAt - now),
      );
      this.ctx.storage.sql.exec(
        "UPDATE access_requests SET expires_at = ? WHERE request_id = ?",
        release.expiresAt,
        params.requestId,
      );

      // Pre-budget predictable > 512 KB inline overflows once on first read so grace retries never re-mint URLs.
      let inlineBudgetRemaining: number = LIMITS.INLINE_ATTACHMENT_TOTAL_BYTES;
      for (const item of release.items) {
        const keptInline: InlineCandidateAttachment[] = [];
        for (const cand of item.inline_candidates) {
          if (
            cand.size >= 0 &&
            cand.size <= LIMITS.INLINE_ATTACHMENT_BYTES &&
            cand.size <= inlineBudgetRemaining
          ) {
            keptInline.push(cand);
            inlineBudgetRemaining -= cand.size;
          } else {
            item.pending_downloads.push(cand);
          }
        }
        item.inline_candidates = keptInline;
      }

      for (const item of release.items) {
        const urls: DownloadableAttachment[] = [];
        for (const att of item.pending_downloads) {
          const minted = this.mintDownloadTokenSync({
            agentId: params.agentId,
            collection: "vault",
            blobKey: att.blob_key,
            itemKey: item.itemKeyRaw,
            iv: att.iv,
            itemId: item.id,
            attIndex: att.index,
            filename: att.filename,
            contentType: att.content_type,
            size: att.size,
          });
          urls.push({
            index: att.index,
            filename: att.filename,
            content_type: att.content_type,
            size: att.size,
            download_url: minted.download_url,
            expires_in_seconds: minted.expires_in_seconds,
            single_use: true,
          });
        }
        release.mintedDownloadUrls.set(item.id, urls);
      }
    }

    const effectiveIncludeHtml =
      params.includeHtml !== undefined
        ? params.includeHtml
        : row.include_html === 1;

    const outItems: VaultReleaseDoItem[] = release.items.map((item) => {
      const hasNonEmptyHtml =
        item.html !== null && item.html.trim().length > 0;
      const omitHtml =
        !effectiveIncludeHtml &&
        item.text !== null &&
        item.text.trim().length >= HTML_STUB_MIN_TRIMMED_CHARS;
      const deliveredHtml = omitHtml ? null : item.html;
      const hasHtml = omitHtml && hasNonEmptyHtml;

      return {
        id: item.id,
        created_at: item.created_at,
        tags: item.tags,
        content: {
          headers: item.headers,
          forwarded_from: item.forwarded_from,
          forwarded_date: item.forwarded_date,
          text: item.text,
          html: deliveredHtml,
        },
        has_html: hasHtml,
        inline_candidates: item.inline_candidates,
        downloadable_attachments:
          release.mintedDownloadUrls.get(item.id) ?? [],
        itemKeyB64Url:
          item.inline_candidates.length > 0
            ? toBase64Url(item.itemKeyRaw)
            : null,
      };
    });

    return { status: "approved", items: outItems };
  }

  async claimVaultResult(params: {
    requestId: string;
    agentId: string;
    includeHtml?: boolean;
    nowMs?: number;
  }): Promise<VaultClaimResult> {
    return this.claimReleaseSync(params);
  }

  /**
   * Idempotently mints (or returns the cached) single-use download token for an
   * overflow or fatal-UTF-8 vault attachment during an active release grace window.
   */
  async mintOrGetReleaseDownloadToken(params: {
    requestId: string;
    agentId: string;
    itemId: string;
    attIndex: number;
    blobKey: string;
    iv: string;
    filename: string;
    contentType: string;
    size: number;
  }): Promise<
    | { ok: true; attachment: DownloadableAttachment }
    | { ok: false; errorCode: "disabled" | "expired" }
  > {
    this.cleanup();
    if (!this.isAgentsEnabledSync()) {
      return { ok: false, errorCode: "disabled" };
    }
    const release = this.releases.get(params.requestId);
    if (
      !release ||
      release.agentId !== params.agentId ||
      release.expiresAt <= Date.now()
    ) {
      return { ok: false, errorCode: "expired" };
    }
    const cacheKey = `${params.itemId}:${params.attIndex}`;
    const existing = release.overflowDownloadUrls.get(cacheKey);
    if (existing) {
      return { ok: true, attachment: existing };
    }
    const itemEntry = release.items.find((it) => it.id === params.itemId);
    if (!itemEntry) {
      return { ok: false, errorCode: "expired" };
    }
    const minted = this.mintDownloadTokenSync({
      agentId: params.agentId,
      collection: "vault",
      blobKey: params.blobKey,
      itemKey: itemEntry.itemKeyRaw,
      iv: params.iv,
      itemId: params.itemId,
      attIndex: params.attIndex,
      filename: params.filename,
      contentType: params.contentType,
      size: params.size,
    });
    const attachment: DownloadableAttachment = {
      index: params.attIndex,
      filename: params.filename,
      content_type: params.contentType,
      size: params.size,
      download_url: minted.download_url,
      expires_in_seconds: minted.expires_in_seconds,
      single_use: true,
    };
    release.overflowDownloadUrls.set(cacheKey, attachment);
    return { ok: true, attachment };
  }

  /**
   * Abort-safe long-poll endpoint (called via doStub.fetch(..., { signal })).
   * Detaches cleanly on abort and NEVER triggers firstReadAt.
   */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/internal/wait") {
      return new Response("Not found", { status: 404 });
    }

    const body = (await request.json()) as {
      requestId: string;
      agentId: string;
      includeHtml?: boolean;
      waitSeconds: number;
    };

    if (request.signal.aborted) {
      return new Response(JSON.stringify({ aborted: true }), {
        status: 499,
        headers: { "Content-Type": "application/json" },
      });
    }

    const initial = this.claimReleaseSync({
      requestId: body.requestId,
      agentId: body.agentId,
      includeHtml: body.includeHtml,
    });
    if (initial.status !== "pending" || body.waitSeconds <= 0) {
      return new Response(JSON.stringify(initial), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    const waitMs = Math.min(
      Math.max(0, body.waitSeconds) * 1000,
      Math.max(0, initial.expires_in_seconds * 1000),
    );

    const wakeReason = await new Promise<"woken" | "timeout" | "abort" | "disabled">(
      (resolve) => {
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | undefined;

        const detach = () => {
          if (timer !== undefined) {
            clearTimeout(timer);
            timer = undefined;
          }
          request.signal.removeEventListener("abort", onAbort);
          const set = this.waiters.get(body.requestId);
          if (set) {
            set.delete(onNotify);
            if (set.size === 0) {
              this.waiters.delete(body.requestId);
            }
          }
        };

        const finish = (outcome: "woken" | "timeout" | "abort" | "disabled") => {
          if (settled) return;
          settled = true;
          detach();
          resolve(outcome);
        };

        const onNotify = (reason?: "disabled") => {
          finish(reason === "disabled" ? "disabled" : "woken");
        };
        const onAbort = () => finish("abort");

        let set = this.waiters.get(body.requestId);
        if (!set) {
          set = new Set();
          this.waiters.set(body.requestId, set);
        }
        set.add(onNotify);
        request.signal.addEventListener("abort", onAbort, { once: true });
        timer = setTimeout(() => finish("timeout"), waitMs);
      },
    );

    if (wakeReason === "abort" || request.signal.aborted) {
      return new Response(JSON.stringify({ aborted: true }), {
        status: 499,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (wakeReason === "disabled") {
      return new Response(JSON.stringify({ status: "disabled" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    const result = this.claimReleaseSync({
      requestId: body.requestId,
      agentId: body.agentId,
      includeHtml: body.includeHtml,
    });
    return new Response(JSON.stringify(result), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }

  /**
   * Lists inbox and vault items newest-first reading `items` only (never `item_bodies`).
   */
  async listAllItems(
    params: {
      collection?: Collection;
      tag?: string;
      before?: string;
      limit?: number;
    } = {},
  ): Promise<ItemsListResult> {
    this.cleanup();

    const rawLimit =
      typeof params.limit === "number" && Number.isFinite(params.limit)
        ? params.limit
        : 50;
    const limit = Math.min(
      LIMITS.APPROVE_PAGE_SIZE,
      Math.max(1, Math.trunc(rawLimit)),
    );

    const conditions: string[] = [];
    const bindings: SqlStorageValue[] = [];
    if (params.collection === "inbox" || params.collection === "vault") {
      conditions.push("collection = ?");
      bindings.push(params.collection);
    }
    if (params.before !== undefined) {
      conditions.push("id < ?");
      bindings.push(params.before);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const sql = `SELECT id, collection, tags_json, metadata_json, summary_json, attachment_count, created_at
      FROM items
      ${where}
      ORDER BY id DESC`;

    const tagNeedle = params.tag ? params.tag.toLowerCase() : null;
    const items: ItemsListEntry[] = [];
    let hasMore = false;

    interface ListRow extends Record<string, SqlStorageValue> {
      id: string;
      collection: string;
      tags_json: string;
      metadata_json: string | null;
      summary_json: string | null;
      attachment_count: number;
      created_at: number;
    }

    for (const row of this.ctx.storage.sql.exec<ListRow>(sql, ...bindings)) {
      const tags = JSON.parse(row.tags_json) as string[];
      if (tagNeedle && !tags.some((t) => t.toLowerCase() === tagNeedle)) {
        continue;
      }
      if (row.collection === "inbox" && row.metadata_json !== null) {
        items.push({
          id: row.id,
          collection: "inbox",
          tags,
          created_at: row.created_at,
          attachment_count: row.attachment_count,
          metadata: JSON.parse(row.metadata_json) as ItemMetadata,
        });
      } else if (row.collection === "vault" && row.summary_json !== null) {
        const envObj = JSON.parse(row.summary_json) as SealedSummaryEnvelope;
        items.push({
          id: row.id,
          collection: "vault",
          tags,
          created_at: row.created_at,
          attachment_count: row.attachment_count,
          wrappedKey: envObj.wrappedKey,
          summary: envObj.summary,
        });
      } else {
        continue;
      }

      if (items.length > limit) {
        items.pop();
        hasMore = true;
        break;
      }
    }

    return {
      agentsEnabled: this.isAgentsEnabledSync(),
      items,
      next_before: hasMore ? items[items.length - 1].id : null,
      tagsSummary: this.computeTagsListSync(),
    };
  }

  /**
   * Inbox-only body preview (returns null for vault or missing IDs).
   * Overlays metadata_json.forwarded_date and provides a 64 KB linear
   * tag-stripped fallback when plain text is empty or a short stub.
   */
  async getInboxItemBody(itemId: string): Promise<InboxBodyPreview | null> {
    this.cleanup();
    const rows = this.ctx.storage.sql
      .exec<{ id: string; metadata_json: string | null; body_json: string }>(
        `SELECT i.id, i.metadata_json, b.body_json
         FROM items i
         JOIN item_bodies b ON b.item_id = i.id
         WHERE i.id = ? AND i.collection = 'inbox'
         LIMIT 1`,
        itemId,
      )
      .toArray();
    if (rows.length === 0) return null;

    const row = rows[0];
    const metadata = row.metadata_json
      ? (JSON.parse(row.metadata_json) as ItemMetadata)
      : null;
    const inboxKey = await this.getInboxKey();
    const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
    const contentJson = await openInboxBody(inboxKey, row.id, envelope);
    const content = JSON.parse(contentJson) as ItemContent;

    const effectiveForwardedDate =
      metadata && "forwarded_date" in metadata
        ? (metadata.forwarded_date ?? null)
        : (content.forwarded_date ?? null);

    const rawText = content.text ?? null;
    const rawHtml = content.html ?? null;
    const hasNonEmptyHtml = rawHtml !== null && rawHtml.trim().length > 0;
    const plainTrimmedLen = rawText !== null ? rawText.trim().length : 0;

    let previewText: string | null = rawText;
    let textSource: "plain" | "html_stripped" = "plain";
    if (plainTrimmedLen < HTML_STUB_MIN_TRIMMED_CHARS && hasNonEmptyHtml) {
      previewText = stripHtmlToText(rawHtml!, LIMITS.HTML_PREVIEW_MAX_CHARS);
      textSource = "html_stripped";
    }

    return {
      id: row.id,
      collection: "inbox",
      headers: content.headers,
      forwarded_from: content.forwarded_from,
      forwarded_date: effectiveForwardedDate,
      text: previewText,
      text_source: textSource,
      has_html: hasNonEmptyHtml,
      attachments: content.attachments.map(({ index, filename, content_type, size }) => ({
        index,
        filename,
        content_type,
        size,
      })),
    };
  }

  /**
   * Updates tags and/or original date override without modifying item_bodies.
   */
  async updateItem(input: UpdateItemInput): Promise<UpdateItemResult> {
    this.cleanup();
    const rows = this.ctx.storage.sql
      .exec<{
        id: string;
        collection: string;
        tags_json: string;
        metadata_json: string | null;
        summary_json: string | null;
      }>(
        "SELECT id, collection, tags_json, metadata_json, summary_json FROM items WHERE id = ? LIMIT 1",
        input.id,
      )
      .toArray();
    if (rows.length === 0) {
      return {
        ok: false,
        status: 404,
        errorCode: "not_found",
        message: "Item not found",
      };
    }

    const row = rows[0];
    const nextTags =
      input.tags !== undefined
        ? input.tags
        : (JSON.parse(row.tags_json) as string[]);

    if (row.collection === "inbox") {
      if (input.summary !== undefined) {
        return {
          ok: false,
          status: 400,
          errorCode: "invalid_field",
          message: "summary cannot be updated on inbox items",
        };
      }
      if (row.metadata_json === null) {
        return {
          ok: false,
          status: 500,
          errorCode: "corrupt_metadata",
          message: "Inbox item metadata is missing",
        };
      }
      const metadata = JSON.parse(row.metadata_json) as ItemMetadata;
      if (input.hasForwardedDate) {
        metadata.forwarded_date = input.forwardedDate ?? null;
      }
      this.ctx.storage.sql.exec(
        "UPDATE items SET tags_json = ?, metadata_json = ? WHERE id = ?",
        JSON.stringify(nextTags),
        JSON.stringify(metadata),
        row.id,
      );
      return {
        ok: true,
        id: row.id,
        collection: "inbox",
        tags: nextTags,
        metadata,
        tagsSummary: this.computeTagsListSync(),
      };
    }

    if (row.collection === "vault") {
      if (input.hasForwardedDate) {
        return {
          ok: false,
          status: 400,
          errorCode: "plaintext_date_forbidden",
          message: "Plaintext forwarded_date cannot be set on vault items; re-seal summary client-side",
        };
      }
      if (row.summary_json === null) {
        return {
          ok: false,
          status: 500,
          errorCode: "corrupt_summary",
          message: "Vault item summary envelope is missing",
        };
      }
      const existingEnv = JSON.parse(row.summary_json) as SealedSummaryEnvelope;
      let nextSummary = existingEnv.summary;

      if (input.summary !== undefined) {
        if (input.summary.iv === existingEnv.summary.iv) {
          return {
            ok: false,
            status: 400,
            errorCode: "iv_reused",
            message: "Re-sealed summary must use a fresh 12-byte IV",
          };
        }
        const newEnv: SealedSummaryEnvelope = {
          v: 1,
          alg: "RSA-OAEP-256+A256GCM",
          wrappedKey: existingEnv.wrappedKey,
          summary: {
            iv: input.summary.iv,
            ct: input.summary.ct,
          },
        };
        nextSummary = newEnv.summary;
        this.ctx.storage.sql.exec(
          "UPDATE items SET tags_json = ?, summary_json = ? WHERE id = ?",
          JSON.stringify(nextTags),
          JSON.stringify(newEnv),
          row.id,
        );
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE items SET tags_json = ? WHERE id = ?",
          JSON.stringify(nextTags),
          row.id,
        );
      }

      return {
        ok: true,
        id: row.id,
        collection: "vault",
        tags: nextTags,
        wrappedKey: existingEnv.wrappedKey,
        summary: nextSummary,
        tagsSummary: this.computeTagsListSync(),
      };
    }

    return {
      ok: false,
      status: 404,
      errorCode: "not_found",
      message: "Item not found",
    };
  }

  /**
   * Atomically adds/removes tags across up to 100 items in one SQLite transaction.
   */
  async bulkUpdateTags(input: BulkTagsInput): Promise<BulkTagsResult> {
    this.cleanup();
    const updatedIds: string[] = [];
    const unchangedIds: string[] = [];
    const skippedMaxTagsIds: string[] = [];
    const missingIds: string[] = [];
    const removeSet = new Set(input.remove);

    this.ctx.storage.transactionSync(() => {
      for (const id of input.ids) {
        const rows = this.ctx.storage.sql
          .exec<{ id: string; tags_json: string }>(
            "SELECT id, tags_json FROM items WHERE id = ? LIMIT 1",
            id,
          )
          .toArray();
        if (rows.length === 0) {
          missingIds.push(id);
          continue;
        }
        const currentTags = JSON.parse(rows[0].tags_json) as string[];
        const nextTags: string[] = [];
        const seen = new Set<string>();
        for (const t of currentTags) {
          if (removeSet.has(t) || seen.has(t)) continue;
          seen.add(t);
          nextTags.push(t);
        }
        for (const t of input.add) {
          if (seen.has(t)) continue;
          seen.add(t);
          nextTags.push(t);
        }
        if (nextTags.length > LIMITS.MAX_TAGS) {
          skippedMaxTagsIds.push(id);
          continue;
        }
        const same =
          nextTags.length === currentTags.length &&
          nextTags.every((t, idx) => t === currentTags[idx]);
        if (same) {
          unchangedIds.push(id);
          continue;
        }
        this.ctx.storage.sql.exec(
          "UPDATE items SET tags_json = ? WHERE id = ?",
          JSON.stringify(nextTags),
          id,
        );
        updatedIds.push(id);
      }
    });

    return {
      updatedIds,
      unchangedIds,
      skippedMaxTagsIds,
      missingIds,
      tagsSummary: this.computeTagsListSync(),
    };
  }

  /**
   * Batched delete metadata lookup (1 DO RPC for bulk-delete).
   */
  async getItemsDeleteInfo(ids: string[]): Promise<ItemsDeleteInfoResult> {
    this.cleanup();
    const found: ItemDeleteInfo[] = [];
    const missingIds: string[] = [];
    for (const id of ids) {
      const rows = this.ctx.storage.sql
        .exec<{ id: string; collection: string; attachment_count: number }>(
          "SELECT id, collection, attachment_count FROM items WHERE id = ? LIMIT 1",
          id,
        )
        .toArray();
      if (rows.length === 0) {
        missingIds.push(id);
        continue;
      }
      const row = rows[0];
      if (row.collection !== "inbox" && row.collection !== "vault") {
        missingIds.push(id);
        continue;
      }
      found.push({
        id: row.id,
        collection: row.collection,
        attachmentCount: row.attachment_count,
      });
    }
    return { found, missingIds };
  }

  async getItemDeleteInfo(itemId: string): Promise<ItemDeleteInfo | null> {
    this.cleanup();
    const rows = this.ctx.storage.sql
      .exec<{ id: string; collection: string; attachment_count: number }>(
        "SELECT id, collection, attachment_count FROM items WHERE id = ? LIMIT 1",
        itemId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const row = rows[0];
    if (row.collection !== "inbox" && row.collection !== "vault") {
      return null;
    }
    return {
      id: row.id,
      collection: row.collection,
      attachmentCount: row.attachment_count,
    };
  }

  /**
   * Atomically deletes item_bodies + items rows (called only AFTER BlobStore deletes succeed),
   * and immediately purges any live RAM download tokens or releases referencing this item.
   */
  async deleteItem(itemId: string): Promise<boolean> {
    this.cleanup();
    let deleted = false;
    this.ctx.storage.transactionSync(() => {
      const exists = this.ctx.storage.sql
        .exec<{ hit: number }>(
          "SELECT 1 AS hit FROM items WHERE id = ? LIMIT 1",
          itemId,
        )
        .toArray();
      if (exists.length === 0) return;
      this.ctx.storage.sql.exec(
        "DELETE FROM item_bodies WHERE item_id = ?",
        itemId,
      );
      this.ctx.storage.sql.exec("DELETE FROM items WHERE id = ?", itemId);
      deleted = true;
    });
    if (deleted) {
      for (const [token, entry] of this.downloadTokens) {
        if (entry.itemId === itemId) {
          this.downloadTokens.delete(token);
          entry.itemKey?.fill(0);
          entry.cancelKeepalive();
        }
      }
      for (const [requestId, entry] of [...this.releases.entries()]) {
        let removedAny = false;
        const keptItems: ReleaseItemEntry[] = [];
        for (const it of entry.items) {
          if (it.id === itemId) {
            it.itemKeyRaw.fill(0);
            removedAny = true;
          } else {
            keptItems.push(it);
          }
        }
        if (removedAny) {
          entry.items = keptItems;
          entry.mintedDownloadUrls.delete(itemId);
          for (const key of [...entry.overflowDownloadUrls.keys()]) {
            if (key.startsWith(`${itemId}:`)) {
              entry.overflowDownloadUrls.delete(key);
            }
          }
          if (entry.items.length === 0) {
            this.disposeRelease(requestId, entry);
            this.ctx.storage.sql.exec(
              "DELETE FROM access_requests WHERE request_id = ?",
              requestId,
            );
          }
        }
      }
    }
    return deleted;
  }
}
