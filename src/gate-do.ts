import { DurableObject } from "cloudflare:workers";
import { LIMITS, parseConfig } from "./config";
import { importAesKey, openInboxBody, toBase64Url } from "./crypto";
import { isInlineTextAttachment } from "./ingest/forward";
import type {
  AppConfig,
  DownloadableAttachment,
  DownloadTokenMeta,
  Env,
  InboxListItem,
  InboxListParams,
  InboxListResult,
  InboxReadDoItem,
  InboxReadDoResult,
  InlineCandidateAttachment,
  ItemContent,
  ItemMetadata,
  MintDownloadTokenInput,
  PublicDownloadMeta,
  PutItemInput,
  SealedBodyEnvelope,
  TagsListResult,
} from "./types";

const encoder = new TextEncoder();
const HTML_STUB_MIN_TRIMMED_CHARS = 200;

interface DownloadTokenEntry extends DownloadTokenMeta {
  cancelKeepalive: () => void;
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
    }
  }

  async tagsList(): Promise<TagsListResult> {
    this.cleanup();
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
    if (params.since !== undefined) {
      conditions.push("created_at >= ?");
      bindings.push(params.since);
    }
    if (params.until !== undefined) {
      conditions.push("created_at <= ?");
      bindings.push(params.until);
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
          `SELECT i.id, i.created_at, i.tags_json, b.body_json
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
      const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
      const contentJson = await openInboxBody(inboxKey, row.id, envelope);
      const content = JSON.parse(contentJson) as ItemContent;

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
}
