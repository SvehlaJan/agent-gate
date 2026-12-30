import type { BlobStore } from "../blobs";
import { LIMITS } from "../config";
import {
  buildAad,
  bytesToHex,
  generateUuidV7,
  hmacSha256Hex,
  importAesKey,
  importVaultPublicKey,
  sealBytes,
  sealInboxBody,
  sealVaultBody,
  sealVaultSummary,
  toBase64Url,
  wrapItemKey,
} from "../crypto";
import type { GateDO } from "../gate-do";
import { logEvent } from "../log";
import type {
  AppConfig,
  Collection,
  ItemContent,
  ItemMetadata,
  MarkdownStatus,
} from "../types";
import { sanitizeAttachmentFilename } from "./forward";
import {
  type ToMarkdownFn,
  convertBinaryToMarkdown,
  truncateMarkdownToJsonBudget,
} from "./markdown";

const encoder = new TextEncoder();

export interface ImportDocumentParams {
  rawBytes: Uint8Array | null;
  collection: Collection;
  tags: string[];
  filename: string;
  contentType: string;
  title?: string;
  date?: string | null;
  config: AppConfig;
  doStub: DurableObjectStub<GateDO>;
  blobStore: BlobStore;
  toMarkdownFn?: ToMarkdownFn;
  traceId?: string;
}

export interface DocumentImportSizes {
  rawSize: number;
  attachmentBytes?: number;
  markdownBytes?: number;
  aiMs?: number;
  blobMs?: number;
}

export type ImportDocumentResult =
  | {
      ok: true;
      status: "imported";
      id: string;
      collection: Collection;
      tags: string[];
      markdown_status: MarkdownStatus;
      sizes: DocumentImportSizes;
    }
  | {
      ok: true;
      status: "duplicate";
      collection: Collection;
      sizes: DocumentImportSizes;
    }
  | {
      ok: false;
      status: number;
      errorCode: string;
      message: string;
      sizes: DocumentImportSizes;
    };

/**
 * Authenticated standalone document import pipeline (`POST /api/import/document`).
 * Deduplicates by SHA-256 HMAC before calling Workers AI or writing to R2.
 */
export async function importDocument(
  params: ImportDocumentParams,
): Promise<ImportDocumentResult> {
  let rawBytes = params.rawBytes;
  const rawSize = rawBytes ? rawBytes.byteLength : 0;
  if (!rawBytes || rawSize === 0) {
    params.rawBytes = null;
    return {
      ok: false,
      status: 400,
      errorCode: "empty_body",
      message: "Empty document body",
      sizes: { rawSize },
    };
  }
  if (rawSize > LIMITS.MAX_DOCUMENT_UPLOAD_BYTES) {
    rawBytes = null;
    params.rawBytes = null;
    return {
      ok: false,
      status: 413,
      errorCode: "oversize_document",
      message: "Document exceeds 10 MB limit",
      sizes: { rawSize },
    };
  }

  let vaultPublicKeyJwk: JsonWebKey | null = null;
  if (params.collection === "vault") {
    vaultPublicKeyJwk = await params.doStub.getVaultPublicKeyJwk();
    if (!vaultPublicKeyJwk) {
      rawBytes = null;
      params.rawBytes = null;
      return {
        ok: false,
        status: 409,
        errorCode: "vault_not_configured",
        message: "Vault is not configured; complete /setup first",
        sizes: { rawSize },
      };
    }
  }

  const buf =
    rawBytes.byteOffset === 0 && rawBytes.byteLength === rawBytes.buffer.byteLength
      ? (rawBytes.buffer as ArrayBuffer)
      : rawBytes;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  const messageIdHmac = await hmacSha256Hex(
    params.config.sessionSecret,
    `doc:${params.collection}:${bytesToHex(digest)}`,
  );

  if (await params.doStub.hasMessageId(messageIdHmac)) {
    rawBytes = null;
    params.rawBytes = null;
    return {
      ok: true,
      status: "duplicate",
      collection: params.collection,
      sizes: { rawSize },
    };
  }

  const safeFilename = sanitizeAttachmentFilename(params.filename, 0);
  const title = (params.title?.trim() || safeFilename).slice(0, LIMITS.MAX_SUBJECT_CHARS);
  const createdAt = Date.now();
  const dateStr = params.date ?? new Date(createdAt).toISOString();
  const itemId = generateUuidV7(createdAt);

  const conv = await convertBinaryToMarkdown({
    filename: safeFilename,
    contentType: params.contentType,
    bytes: rawBytes,
    toMarkdownFn: params.toMarkdownFn,
    deadlineMs: Date.now() + LIMITS.TO_MARKDOWN_TOTAL_BUDGET_MS,
  });
  if (conv.status === "failed") {
    logEvent(params.config, {
      traceId: params.traceId,
      event: "ai.to_markdown",
      outcome: "reject",
      errorCode: conv.errorCode ?? "ai_error",
      itemId,
      collection: params.collection,
      attachmentCount: 1,
      aiMs: conv.aiMs,
    });
  }

  let finalMarkdown: string | null = null;
  let markdownStatus: MarkdownStatus = conv.status;
  let markdownTruncated = false;
  let markdownBytes = 0;

  if (conv.markdown !== null) {
    const budget = LIMITS.MAX_CONTENT_BYTES - 4096;
    const trunc = truncateMarkdownToJsonBudget(
      conv.markdown,
      LIMITS.MAX_ITEM_MARKDOWN_BYTES,
      budget,
    );
    finalMarkdown = trunc.text;
    markdownTruncated = trunc.truncated;
    if (trunc.truncated) markdownStatus = "truncated";
    markdownBytes = encoder.encode(finalMarkdown).byteLength;
  }

  const blobKey = `${params.collection}/${itemId}/0`;
  const alg = params.collection === "vault" ? "RSA-OAEP-256+A256GCM" : "A256GCM";
  const blobStart = Date.now();
  let itemKeyRaw: Uint8Array | null = null;
  let uploaded = false;

  try {
    let sealKey: CryptoKey;
    let wrappedKey: string | null = null;

    if (params.collection === "vault") {
      const pubKey = await importVaultPublicKey(vaultPublicKeyJwk!);
      itemKeyRaw = new Uint8Array(32);
      crypto.getRandomValues(itemKeyRaw);
      sealKey = await importAesKey(itemKeyRaw, ["encrypt"]);
      wrappedKey = await wrapItemKey(pubKey, itemKeyRaw);
    } else {
      sealKey = await importAesKey(params.config.inboxKeyBytes, ["encrypt"]);
    }

    const attAad = buildAad({
      alg,
      id: itemId,
      collection: params.collection,
      part: "att:0",
    });
    const { iv, ciphertext } = await sealBytes(sealKey, rawBytes, attAad);
    rawBytes = null;
    params.rawBytes = null;

    try {
      await params.blobStore.put(blobKey, ciphertext);
      uploaded = true;
    } catch {
      return {
        ok: false,
        status: 500,
        errorCode: "blob_put_failed",
        message: "Failed to store document blob",
        sizes: {
          rawSize,
          attachmentBytes: rawSize,
          markdownBytes,
          aiMs: conv.aiMs,
          blobMs: Date.now() - blobStart,
        },
      };
    }

    const blobMs = Date.now() - blobStart;

    const content: ItemContent = {
      kind: "document",
      headers: {
        from: "",
        to: "",
        subject: title,
        date: dateStr,
        message_id: "",
      },
      forwarded_from: null,
      forwarded_date: params.date ?? null,
      text: null,
      html: null,
      markdown: finalMarkdown,
      markdown_status: markdownStatus,
      markdown_truncated: markdownTruncated,
      attachments: [
        {
          index: 0,
          filename: safeFilename,
          content_type: params.contentType,
          size: rawSize,
          blob_key: blobKey,
          iv: toBase64Url(iv),
          has_markdown: finalMarkdown !== null,
          markdown_status: markdownStatus,
          markdown: null,
        },
      ],
    };

    const metadata: ItemMetadata = {
      kind: "document",
      from: "",
      forwarded_from: null,
      forwarded_date: params.date ?? null,
      subject: title,
      date: dateStr,
      markdown_status: markdownStatus,
      attachments: [
        {
          index: 0,
          filename: safeFilename,
          content_type: params.contentType,
          size: rawSize,
          has_markdown: finalMarkdown !== null,
          markdown_status: markdownStatus,
        },
      ],
    };

    const putInput =
      params.collection === "vault"
        ? {
            id: itemId,
            collection: "vault" as const,
            tags: params.tags,
            metadata: null,
            summary: await sealVaultSummary(
              sealKey,
              itemId,
              wrappedKey!,
              JSON.stringify(metadata),
            ),
            messageIdHmac,
            attachmentCount: 1,
            createdAt,
            body: await sealVaultBody(sealKey, itemId, JSON.stringify(content)),
          }
        : {
            id: itemId,
            collection: "inbox" as const,
            tags: params.tags,
            metadata,
            summary: null,
            messageIdHmac,
            attachmentCount: 1,
            createdAt,
            body: await sealInboxBody(sealKey, itemId, JSON.stringify(content)),
          };

    const putRes = await params.doStub.putItem(putInput);
    if (!putRes.ok) {
      if (uploaded) {
        await params.blobStore.delete(blobKey).catch(() => {});
      }
      return {
        ok: true,
        status: "duplicate",
        collection: params.collection,
        sizes: { rawSize, attachmentBytes: rawSize, markdownBytes, aiMs: conv.aiMs, blobMs },
      };
    }

    return {
      ok: true,
      status: "imported",
      id: itemId,
      collection: params.collection,
      tags: params.tags,
      markdown_status: markdownStatus,
      sizes: {
        rawSize,
        attachmentBytes: rawSize,
        markdownBytes,
        aiMs: conv.aiMs,
        blobMs,
      },
    };
  } catch (err) {
    if (uploaded) {
      await params.blobStore.delete(blobKey).catch(() => {});
    }
    throw err;
  } finally {
    itemKeyRaw?.fill(0);
  }
}
