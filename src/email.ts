import PostalMime, { type Address, type Email } from "postal-mime";
import { type BlobStore, R2BlobStore } from "./blobs";
import { LIMITS, parseConfig } from "./config";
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
} from "./crypto";
import type { GateDO } from "./gate-do";
import {
  extractForwardedDate,
  extractForwardedFrom,
  sanitizeAttachmentFilename,
  shouldKeepAttachment,
  stripHtmlToText,
  stripLeakedHtmlHeaderPrefix,
} from "./ingest/forward";
import {
  type ToMarkdownFn,
  convertBinaryToMarkdown,
  createWorkersAiToMarkdown,
  selectEmailBodyMarkdown,
  truncateMarkdownToJsonBudget,
} from "./ingest/markdown";
import { routeRecipient } from "./ingest/route";
import { readHeaderBlock, verifyHeaders } from "./ingest/verify";
import { generateTraceId, logEvent } from "./log";
import { sendThrottledErrorAlert } from "./telegram";
import type {
  AppConfig,
  AttachmentDescriptor,
  Collection,
  Env,
  ItemContent,
  ItemMetadata,
} from "./types";

const encoder = new TextEncoder();
const GENERIC_REJECT = "Message rejected";
// Base64url encoding of any 12-byte AES-GCM IV is always exactly 16 characters.
const PLACEHOLDER_IV_12B = "AAAAAAAAAAAAAAAA";

export interface EmailDeps {
  blobStore?: BlobStore;
  fetchFn?: typeof fetch;
  doStub?: DurableObjectStub<GateDO>;
  toMarkdownFn?: ToMarkdownFn;
}

interface KeptAttachment {
  index: number;
  filename: string;
  contentType: string;
  size: number;
  bytes: Uint8Array | null;
  blobKey: string;
}

interface ErrorSizes {
  rawSize?: number;
  headerBytes?: number;
  contentBytes?: number;
  attachmentBytes?: number;
  markdownBytes?: number;
  parseMs?: number;
  aiMs?: number;
  blobMs?: number;
}

export interface ImportEmlParams {
  rawBytes: Uint8Array | null;
  collection: Collection;
  tags: string[];
  config: AppConfig;
  doStub: DurableObjectStub<GateDO>;
  blobStore: BlobStore;
  vaultPublicKeyJwk?: JsonWebKey | null;
  toMarkdownFn?: ToMarkdownFn;
  deadlineMs?: number;
  traceId?: string;
}

export type ImportEmlResult =
  | {
      ok: true;
      status: "imported";
      id: string;
      collection: Collection;
      tags: string[];
      attachmentCount: number;
      sizes: ErrorSizes;
    }
  | {
      ok: true;
      status: "duplicate";
      collection: Collection;
      sizes: ErrorSizes;
    }
  | {
      ok: false;
      status: number;
      errorCode: string;
      message: string;
      sizes: ErrorSizes;
    };

type SealAndStoreResult =
  | {
      ok: true;
      id: string;
      attachmentCount: number;
      sizes: ErrorSizes;
    }
  | {
      ok: false;
      errorCode:
        | "subject_too_long"
        | "too_many_attachments"
        | "filename_too_long"
        | "oversize_attachment"
        | "oversize_content"
        | "duplicate_message_id"
        | "blob_put_failed"
        | "store_failed";
      sizes: ErrorSizes;
    };

const STANDARD_EMAIL_HEADERS = new Set([
  "from",
  "to",
  "cc",
  "subject",
  "date",
  "message-id",
  "received",
  "mime-version",
  "content-type",
]);

function clampEmailDate(
  rawDate: string | undefined,
  referenceCreatedAtMs: number,
): string | null {
  const parsedMs =
    typeof rawDate === "string" ? Date.parse(rawDate) : Number.NaN;
  const minMs = Date.UTC(LIMITS.MIN_FORWARDED_DATE_YEAR, 0, 1);
  const maxMs = referenceCreatedAtMs + LIMITS.FORWARDED_DATE_FUTURE_SKEW_MS;
  if (!Number.isFinite(parsedMs) || parsedMs < minMs || parsedMs > maxMs) {
    return null;
  }
  return new Date(parsedMs).toISOString();
}

function isEmptyOrPlaceholderText(raw: string): boolean {
  const trimmed = raw.trim();
  return trimmed.length === 0 || trimmed.toLowerCase() === "empty message";
}

function isOuterBodyEmpty(email: Email): boolean {
  if (typeof email.text === "string" && !isEmptyOrPlaceholderText(email.text)) {
    return false;
  }
  if (typeof email.html === "string" && email.html.trim().length > 0) {
    if (email.html.length > LIMITS.HTML_PREVIEW_MAX_CHARS) {
      return false;
    }
    const stripped = stripHtmlToText(email.html, LIMITS.HTML_PREVIEW_MAX_CHARS);
    if (!isEmptyOrPlaceholderText(stripped)) {
      return false;
    }
  }
  return true;
}

function extractUnwrappableEmlParts(
  email: Email,
): Array<Uint8Array | null> | null {
  if (
    !isOuterBodyEmpty(email) ||
    !Array.isArray(email.attachments) ||
    email.attachments.length === 0
  ) {
    return null;
  }

  const emlParts: Array<Uint8Array | null> = [];
  for (const att of email.attachments) {
    const bytes = toUint8Array(att.content, att.encoding);
    if (
      !shouldKeepAttachment({
        mimeType: att.mimeType,
        disposition: att.disposition,
        contentId: att.contentId,
        size: bytes.byteLength,
      })
    ) {
      continue;
    }
    const mime = (att.mimeType ?? "").split(";")[0].trim().toLowerCase();
    if (mime !== "message/rfc822") {
      return null;
    }
    emlParts.push(bytes);
  }

  return emlParts.length > 0 ? emlParts : null;
}

function formatImportFrom(from: Address | undefined): string {
  if (from && !("group" in from)) {
    const addr =
      typeof from.address === "string" ? from.address.trim().toLowerCase() : "";
    const name =
      typeof from.name === "string"
        ? from.name.replace(/[\x00-\x1f\x7f]/g, "").trim()
        : "";
    if (name && addr) return `${name} <${addr}>`.slice(0, 500);
    if (addr) return addr.slice(0, 500);
    if (name) return name.slice(0, 500);
  }
  return "(unknown)";
}

/**
 * Shared post-parse limit enforcement, deduplication, attachment sealing/upload,
 * envelope encryption, and DO persistence used by both `handleEmail` and `importRawEml`.
 */
async function sealAndStoreEmail(params: {
  email: Email;
  collection: Collection;
  tags: string[];
  from: string;
  to: string;
  messageId: string;
  forwardedFrom: string | null;
  forwardedDate: string | null;
  createdAt: number;
  vaultPublicKeyJwk: JsonWebKey | null;
  config: AppConfig;
  doStub: DurableObjectStub<GateDO>;
  blobStore: BlobStore;
  baseSizes: ErrorSizes;
  toMarkdownFn?: ToMarkdownFn;
  deadlineMs?: number;
  traceId?: string;
}): Promise<SealAndStoreResult> {
  const {
    email,
    collection,
    tags,
    from,
    to,
    messageId,
    forwardedFrom,
    forwardedDate,
    createdAt,
    vaultPublicKeyJwk,
    config,
    doStub,
    blobStore,
    baseSizes,
    toMarkdownFn,
  } = params;
  const deadlineMs =
    params.deadlineMs ?? Date.now() + LIMITS.TO_MARKDOWN_TOTAL_BUDGET_MS;

  let latestSizes: ErrorSizes = { ...baseSizes };
  const uploadedKeys: string[] = [];

  try {
    const rawSubject = email.subject ?? "";
    if (rawSubject.length > LIMITS.MAX_SUBJECT_CHARS) {
      return { ok: false, errorCode: "subject_too_long", sizes: latestSizes };
    }

    const itemId = generateUuidV7();
    const kept: KeptAttachment[] = [];
    let attachmentBytes = 0;

    for (const att of email.attachments) {
      const bytes = toUint8Array(att.content, att.encoding);
      if (
        !shouldKeepAttachment({
          mimeType: att.mimeType,
          disposition: att.disposition,
          contentId: att.contentId,
          size: bytes.byteLength,
        })
      ) {
        continue;
      }

      if (kept.length >= LIMITS.MAX_ATTACHMENTS) {
        email.attachments.length = 0;
        return {
          ok: false,
          errorCode: "too_many_attachments",
          sizes: latestSizes,
        };
      }

      if (att.filename && att.filename.length > LIMITS.MAX_FILENAME_CHARS) {
        email.attachments.length = 0;
        return { ok: false, errorCode: "filename_too_long", sizes: latestSizes };
      }

      if (bytes.byteLength > LIMITS.MAX_ATTACHMENT_BYTES) {
        email.attachments.length = 0;
        latestSizes = { ...baseSizes, attachmentBytes: bytes.byteLength };
        return {
          ok: false,
          errorCode: "oversize_attachment",
          sizes: latestSizes,
        };
      }

      const index = kept.length;
      const contentType =
        att.mimeType.split(";")[0].trim().toLowerCase() ||
        "application/octet-stream";
      kept.push({
        index,
        filename: sanitizeAttachmentFilename(att.filename ?? undefined, index),
        contentType,
        size: bytes.byteLength,
        bytes,
        blobKey: `${collection}/${itemId}/${index}`,
      });
      attachmentBytes += bytes.byteLength;
    }
    // Release parsed attachment buffers now that kept owns the references.
    email.attachments.length = 0;

    const dateStr =
      clampEmailDate(email.date, createdAt) ?? new Date(createdAt).toISOString();

    const descriptors: AttachmentDescriptor[] = kept.map((att) => ({
      index: att.index,
      filename: att.filename,
      content_type: att.contentType,
      size: att.size,
      blob_key: att.blobKey,
      iv: PLACEHOLDER_IV_12B,
    }));

    const content: ItemContent = {
      kind: "email",
      headers: {
        from,
        to,
        subject: rawSubject,
        date: dateStr,
        message_id: messageId,
      },
      forwarded_from: forwardedFrom,
      forwarded_date: forwardedDate,
      text: email.text ?? null,
      html: email.html ?? null,
      markdown: null,
      markdown_truncated: false,
      attachments: descriptors,
    };

    // Enforce raw 2 MB ceiling BEFORE computing Markdown or calling Workers AI.
    const baseSerializedBytes = encoder.encode(JSON.stringify(content)).byteLength;
    latestSizes = { ...baseSizes, contentBytes: baseSerializedBytes, attachmentBytes };
    if (baseSerializedBytes > LIMITS.MAX_RAW_CONTENT_BYTES) {
      return { ok: false, errorCode: "oversize_content", sizes: latestSizes };
    }

    // Deduplicate BEFORE running htmlToMarkdown, env.AI.toMarkdown(), or R2 puts.
    const messageIdHmac = await hmacSha256Hex(
      config.sessionSecret,
      `mid:${collection}:${messageId}`,
    );
    if (await doStub.hasMessageId(messageIdHmac)) {
      return {
        ok: false,
        errorCode: "duplicate_message_id",
        sizes: latestSizes,
      };
    }

    // Fail-open Markdown conversion bounded by actual remaining JSON-serialized budget.
    let remainingJsonBudget = Math.max(
      0,
      LIMITS.MAX_CONTENT_BYTES - baseSerializedBytes - 2048,
    );
    let markdownBytes = 0;
    let totalAiMs = 0;

    const rawBodyMd = selectEmailBodyMarkdown(email.text, email.html);
    if (rawBodyMd !== null) {
      const trunc = truncateMarkdownToJsonBudget(
        rawBodyMd,
        LIMITS.MAX_ITEM_MARKDOWN_BYTES,
        remainingJsonBudget,
      );
      content.markdown = trunc.text;
      content.markdown_truncated = trunc.truncated;
      remainingJsonBudget = Math.max(0, remainingJsonBudget - trunc.jsonBytes - 64);
      markdownBytes += encoder.encode(trunc.text).byteLength;
    }

    const metadata: ItemMetadata = {
      kind: "email",
      from,
      forwarded_from: forwardedFrom,
      forwarded_date: forwardedDate,
      subject: rawSubject,
      date: dateStr,
      attachments: kept.map((att) => ({
        index: att.index,
        filename: att.filename,
        content_type: att.contentType,
        size: att.size,
      })),
    };

    const blobStart = Date.now();
    const alg = collection === "vault" ? "RSA-OAEP-256+A256GCM" : "A256GCM";
    let itemKeyRaw: Uint8Array | null = null;
    let putInput: Parameters<GateDO["putItem"]>[0];

    try {
      let sealKey: CryptoKey;
      let wrappedKey: string | null = null;

      if (collection === "vault") {
        const vaultPublicKey = await importVaultPublicKey(vaultPublicKeyJwk!);
        itemKeyRaw = new Uint8Array(32);
        crypto.getRandomValues(itemKeyRaw);
        sealKey = await importAesKey(itemKeyRaw, ["encrypt"]);
        wrappedKey = await wrapItemKey(vaultPublicKey, itemKeyRaw);
      } else {
        sealKey = await importAesKey(config.inboxKeyBytes, ["encrypt"]);
      }

      for (let i = 0; i < kept.length; i++) {
        const att = kept[i];
        try {
          const conv = await convertBinaryToMarkdown({
            filename: att.filename,
            contentType: att.contentType,
            bytes: att.bytes!,
            toMarkdownFn,
            deadlineMs,
          });
          totalAiMs += conv.aiMs;
          if (conv.status === "failed") {
            logEvent(config, {
              traceId: params.traceId,
              event: "ai.to_markdown",
              outcome: "reject",
              errorCode: conv.errorCode ?? "ai_error",
              itemId,
              collection,
              attachmentCount: kept.length,
              aiMs: conv.aiMs,
            });
          }

          if (conv.markdown !== null) {
            const perAttJsonBudget = Math.max(0, remainingJsonBudget - 128);
            const remainingItemMdBytes = Math.max(
              0,
              LIMITS.MAX_ITEM_MARKDOWN_BYTES - markdownBytes,
            );
            const perAttRawBudget = Math.min(
              LIMITS.MAX_ATTACHMENT_MARKDOWN_BYTES,
              remainingItemMdBytes,
            );
            const trunc = truncateMarkdownToJsonBudget(
              conv.markdown,
              perAttRawBudget,
              perAttJsonBudget,
            );
            const finalStatus = trunc.truncated ? "truncated" : conv.status;
            descriptors[i].markdown = trunc.text;
            descriptors[i].markdown_truncated = trunc.truncated;
            descriptors[i].has_markdown = true;
            descriptors[i].markdown_status = finalStatus;
            metadata.attachments[i].has_markdown = true;
            metadata.attachments[i].markdown_status = finalStatus;
            remainingJsonBudget = Math.max(0, remainingJsonBudget - trunc.jsonBytes - 128);
            markdownBytes += encoder.encode(trunc.text).byteLength;
          } else {
            descriptors[i].markdown = null;
            descriptors[i].markdown_truncated = false;
            descriptors[i].has_markdown = false;
            descriptors[i].markdown_status = conv.status;
            metadata.attachments[i].has_markdown = false;
            metadata.attachments[i].markdown_status = conv.status;
          }

          const aad = buildAad({
            alg,
            id: itemId,
            collection,
            part: `att:${i}`,
          });
          const { iv, ciphertext } = await sealBytes(sealKey, att.bytes!, aad);
          att.bytes = null;
          await blobStore.put(att.blobKey, ciphertext);
          uploadedKeys.push(att.blobKey);
          descriptors[i].iv = toBase64Url(iv);
        } catch {
          att.bytes = null;
          const blobMs = Date.now() - blobStart;
          latestSizes = { ...latestSizes, blobMs, aiMs: totalAiMs, markdownBytes };
          await rollbackBlobs(blobStore, uploadedKeys);
          return {
            ok: false,
            errorCode: "blob_put_failed",
            sizes: latestSizes,
          };
        }
      }

      const blobMs = Date.now() - blobStart;
      const finalContentJson = JSON.stringify(content);
      const finalContentBytes = encoder.encode(finalContentJson).byteLength;
      latestSizes = {
        ...baseSizes,
        contentBytes: finalContentBytes,
        attachmentBytes,
        markdownBytes,
        aiMs: totalAiMs,
        blobMs,
      };

      if (collection === "vault") {
        const sealedBody = await sealVaultBody(sealKey, itemId, finalContentJson);
        const sealedSummary = await sealVaultSummary(
          sealKey,
          itemId,
          wrappedKey!,
          JSON.stringify(metadata),
        );
        putInput = {
          id: itemId,
          collection: "vault",
          tags,
          metadata: null,
          summary: sealedSummary,
          messageIdHmac,
          attachmentCount: kept.length,
          createdAt,
          body: sealedBody,
        };
      } else {
        const sealedBody = await sealInboxBody(sealKey, itemId, finalContentJson);
        putInput = {
          id: itemId,
          collection: "inbox",
          tags,
          metadata,
          summary: null,
          messageIdHmac,
          attachmentCount: kept.length,
          createdAt,
          body: sealedBody,
        };
      }
    } finally {
      itemKeyRaw?.fill(0);
    }

    let putResult:
      | { ok: true }
      | { ok: false; errorCode: "duplicate_message_id" };
    try {
      putResult = await doStub.putItem(putInput);
    } catch {
      await rollbackBlobs(blobStore, uploadedKeys);
      return { ok: false, errorCode: "store_failed", sizes: latestSizes };
    }

    if (!putResult.ok) {
      await rollbackBlobs(blobStore, uploadedKeys);
      return {
        ok: false,
        errorCode: putResult.errorCode,
        sizes: latestSizes,
      };
    }

    return {
      ok: true,
      id: itemId,
      attachmentCount: kept.length,
      sizes: latestSizes,
    };
  } catch (err) {
    if (uploadedKeys.length > 0) {
      await rollbackBlobs(blobStore, uploadedKeys);
    }
    throw err;
  }
}

/**
 * Authenticated raw RFC 5322 `.eml` import pipeline (docs/ARCHITECTURE.md §9).
 * Skips Cloudflare header-position/DMARC checks (caller is the Approver) while
 * reusing the exact parsing, attachment filtering, dedup, and sealing logic.
 */
export async function importRawEml(
  params: ImportEmlParams,
): Promise<ImportEmlResult> {
  const { collection, tags, config, doStub, blobStore } = params;
  let rawBytes: Uint8Array | null = params.rawBytes;
  const rawSize = rawBytes ? rawBytes.byteLength : 0;

  if (!rawBytes || rawSize === 0) {
    params.rawBytes = null;
    return {
      ok: false,
      status: 400,
      errorCode: "empty_body",
      message: "Empty .eml body",
      sizes: { rawSize },
    };
  }
  if (rawSize > config.maxRawEmailBytes) {
    rawBytes = null;
    params.rawBytes = null;
    return {
      ok: false,
      status: 413,
      errorCode: "oversize_raw_email",
      message: "Email exceeds maximum allowed raw size",
      sizes: { rawSize },
    };
  }

  let vaultPublicKeyJwk: JsonWebKey | null = null;
  if (collection === "vault") {
    vaultPublicKeyJwk =
      params.vaultPublicKeyJwk ?? (await doStub.getVaultPublicKeyJwk());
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

  // Compute deterministic fallback Message-ID digest BEFORE parsing so rawBytes can be released immediately.
  const fallbackDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", toExactArrayBufferOrView(rawBytes)),
  );

  const parseStart = Date.now();
  let email: Email;
  try {
    const parsePromise = PostalMime.parse(toExactArrayBufferOrView(rawBytes), {
      forceRfc822Attachments: true,
      maxNestingDepth: LIMITS.POSTAL_MIME_MAX_NESTING_DEPTH,
      maxPartCount: LIMITS.POSTAL_MIME_MAX_PART_COUNT,
      maxHeadersSize: LIMITS.POSTAL_MIME_MAX_HEADERS_SIZE,
    });
    // Release both caller references before awaiting parse to bound peak isolate RAM.
    rawBytes = null;
    params.rawBytes = null;
    email = await parsePromise;
  } catch {
    rawBytes = null;
    params.rawBytes = null;
    return {
      ok: false,
      status: 400,
      errorCode: "parse_error",
      message: "Failed to parse RFC 5322 .eml",
      sizes: { rawSize, parseMs: Date.now() - parseStart },
    };
  }
  const parseMs = Date.now() - parseStart;

  const hasEmailHeader =
    Array.isArray(email.headers) &&
    email.headers.some((h) => STANDARD_EMAIL_HEADERS.has(h.key.toLowerCase()));
  if (!hasEmailHeader) {
    return {
      ok: false,
      status: 400,
      errorCode: "parse_error",
      message: "Not a valid RFC 5322 .eml file (missing email headers)",
      sizes: { rawSize, parseMs },
    };
  }

  const parsedMessageId =
    typeof email.messageId === "string" ? email.messageId.trim() : "";
  const messageId =
    parsedMessageId || `<${bytesToHex(fallbackDigest)}@import.local>`;

  const createdAt = Date.now();
  const clampedEmailDate = clampEmailDate(email.date, createdAt);

  if (typeof email.html === "string" && email.html.length > 0) {
    email.html = stripLeakedHtmlHeaderPrefix(email.html);
  }

  const forwardedFrom = extractForwardedFrom(email.text, email.html);
  const forwardedDate =
    extractForwardedDate(email.text, email.html, createdAt) ?? clampedEmailDate;

  const result = await sealAndStoreEmail({
    email,
    collection,
    tags,
    from: formatImportFrom(email.from),
    to: flattenAddresses(email.to)[0] ?? "",
    messageId,
    forwardedFrom,
    forwardedDate,
    createdAt,
    vaultPublicKeyJwk,
    config,
    doStub,
    blobStore,
    baseSizes: { rawSize, parseMs },
    toMarkdownFn: params.toMarkdownFn,
    deadlineMs: params.deadlineMs,
    traceId: params.traceId,
  });

  if (!result.ok) {
    if (result.errorCode === "duplicate_message_id") {
      return { ok: true, status: "duplicate", collection, sizes: result.sizes };
    }
    switch (result.errorCode) {
      case "subject_too_long":
        return {
          ok: false,
          status: 400,
          errorCode: result.errorCode,
          message: `Subject exceeds ${LIMITS.MAX_SUBJECT_CHARS} character limit`,
          sizes: result.sizes,
        };
      case "too_many_attachments":
        return {
          ok: false,
          status: 400,
          errorCode: result.errorCode,
          message: `Too many attachments (max ${LIMITS.MAX_ATTACHMENTS})`,
          sizes: result.sizes,
        };
      case "filename_too_long":
        return {
          ok: false,
          status: 400,
          errorCode: result.errorCode,
          message: `Attachment filename exceeds ${LIMITS.MAX_FILENAME_CHARS} character limit`,
          sizes: result.sizes,
        };
      case "oversize_attachment":
        return {
          ok: false,
          status: 413,
          errorCode: result.errorCode,
          message: "Attachment exceeds 10 MB limit",
          sizes: result.sizes,
        };
      case "oversize_content":
        return {
          ok: false,
          status: 413,
          errorCode: result.errorCode,
          message: "Email text/HTML content exceeds 2 MB limit",
          sizes: result.sizes,
        };
      case "blob_put_failed":
        return {
          ok: false,
          status: 500,
          errorCode: result.errorCode,
          message: "Failed to store attachment blob",
          sizes: result.sizes,
        };
      case "store_failed":
        return {
          ok: false,
          status: 500,
          errorCode: result.errorCode,
          message: "Failed to store imported item",
          sizes: result.sizes,
        };
    }
  }

  return {
    ok: true,
    status: "imported",
    id: result.id,
    collection,
    tags,
    attachmentCount: result.attachmentCount,
    sizes: result.sizes,
  };
}

function concatBytes(chunks: Uint8Array[], totalLength: number): Uint8Array {
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function toExactArrayBufferOrView(buf: Uint8Array): ArrayBuffer | Uint8Array {
  return buf.byteOffset === 0 && buf.byteLength === buf.buffer.byteLength
    ? (buf.buffer as ArrayBuffer)
    : buf;
}

async function cancelReader(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Promise<void> {
  await reader.cancel().catch(() => {});
}

function toUint8Array(
  content: ArrayBuffer | Uint8Array | string,
  encoding?: "base64" | "utf8",
): Uint8Array {
  if (content instanceof Uint8Array) {
    return content;
  }
  if (content instanceof ArrayBuffer) {
    return new Uint8Array(content);
  }
  if (encoding === "base64") {
    const cleaned = content.replace(/\s+/g, "");
    const binary = atob(cleaned);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }
  return encoder.encode(content);
}

function flattenAddresses(list: Address[] | undefined): string[] {
  if (!list) return [];
  const out: string[] = [];
  for (const entry of list) {
    if ("group" in entry && Array.isArray(entry.group)) {
      for (const member of entry.group) {
        if (typeof member.address === "string") {
          out.push(member.address.trim().toLowerCase());
        }
      }
    } else if (typeof entry.address === "string") {
      out.push(entry.address.trim().toLowerCase());
    }
  }
  return out;
}

async function rollbackBlobs(
  blobStore: BlobStore,
  keys: string[],
): Promise<void> {
  for (const key of keys) {
    try {
      await blobStore.delete(key);
    } catch {
      // Best-effort rollback: never mask the original ingest failure.
    }
  }
}

async function alertPostAuthError(
  config: AppConfig,
  doStub: DurableObjectStub<GateDO>,
  fetchFn: typeof fetch,
  errorCode: string,
  sizes: ErrorSizes,
): Promise<void> {
  await sendThrottledErrorAlert(
    config,
    doStub,
    { event: "email.ingest", errorCode, sizes },
    fetchFn,
  );
}

/**
 * Fail-closed email ingestion pipeline (docs/ARCHITECTURE.md §4).
 */
export async function handleEmail(
  message: ForwardableEmailMessage,
  env: Env,
  _ctx: ExecutionContext,
  deps?: EmailDeps,
): Promise<void> {
  const startedAt = Date.now();
  const traceId = generateTraceId();

  let config: AppConfig;
  try {
    config = parseConfig(env);
  } catch {
    message.setReject(GENERIC_REJECT);
    logEvent(
      { logEnabled: env.LOG_ENABLED?.trim().toLowerCase() !== "false" },
      {
        traceId,
        event: "email.ingest",
        outcome: "reject",
        errorCode: "internal_error",
        rawSize: message.rawSize,
        durationMs: Date.now() - startedAt,
      },
    );
    return;
  }

  const fetchFn = deps?.fetchFn ?? fetch;
  let blobStore: BlobStore | undefined;
  let doStub: DurableObjectStub<GateDO> | undefined;

  let activeReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let postAuth = false;
  let collection: "inbox" | "vault" | undefined;
  let rejected = false;
  let latestSizes: ErrorSizes = { rawSize: message.rawSize };
  let unexpectedErrorCode: "internal_error" | "stream_error" = "internal_error";

  const cancelActiveReader = async (): Promise<void> => {
    if (activeReader) {
      const r = activeReader;
      activeReader = null;
      await cancelReader(r);
    }
  };

  const rejectPreAuth = (
    errorCode: string,
    extra: { headerBytes?: number; headerNames?: string[] } = {},
  ): void => {
    rejected = true;
    message.setReject(GENERIC_REJECT);
    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "reject",
      errorCode,
      rawSize: message.rawSize,
      headerBytes: extra.headerBytes,
      headerNames: extra.headerNames,
      durationMs: Date.now() - startedAt,
    });
  };

  const rejectPostAuth = async (
    errorCode: string,
    sizes: ErrorSizes,
    col?: "inbox" | "vault",
    extraLog?: Record<string, unknown>,
  ): Promise<void> => {
    rejected = true;
    message.setReject(GENERIC_REJECT);
    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "reject",
      errorCode,
      collection: col,
      ...extraLog,
      ...sizes,
      durationMs: Date.now() - startedAt,
    });
    if (doStub) {
      await alertPostAuthError(config, doStub, fetchFn, errorCode, sizes);
    }
  };

  try {
    blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
    doStub =
      deps?.doStub ??
      (env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
        locationHint: config.doLocationHint,
      }) as DurableObjectStub<GateDO>);

    // Step 1: Stream <= 64 KB headers and verify by header position (pre-auth; NO Telegram alert).
    let headerResult: Awaited<ReturnType<typeof readHeaderBlock>> | null =
      await readHeaderBlock(message.raw, LIMITS.HEADER_BYTES);
    if (!headerResult.ok) {
      rejectPreAuth(headerResult.errorCode);
      return;
    }

    activeReader = headerResult.reader;
    const headerBytesLen = headerResult.headerBytes.byteLength;
    latestSizes = { rawSize: message.rawSize, headerBytes: headerBytesLen };

    const verified = verifyHeaders(headerResult.headerBytes, {
      envelopeFrom: message.from,
      envelopeTo: message.to,
      allowedSenders: config.allowedSenders,
    });
    if (!verified.ok) {
      headerResult = null;
      await cancelActiveReader();
      rejectPreAuth(verified.errorCode, {
        headerBytes: headerBytesLen,
        headerNames: verified.headerNames,
      });
      return;
    }

    // Release headerResult before buffering/parsing so rawPrefix is not double-pinned.
    let rawPrefix: Uint8Array | null = headerResult.rawPrefix;
    headerResult = null;
    postAuth = true;

    // Step 2: Route recipient (post-auth).
    const route = routeRecipient(message.to);
    if (!route.ok) {
      await cancelActiveReader();
      await rejectPostAuth(route.errorCode, latestSizes);
      return;
    }
    collection = route.collection;

    let vaultPublicKeyJwk: JsonWebKey | null = null;
    if (route.collection === "vault") {
      vaultPublicKeyJwk = await doStub.getVaultPublicKeyJwk();
      if (!vaultPublicKeyJwk) {
        await cancelActiveReader();
        await rejectPostAuth("vault_not_configured", latestSizes, "vault");
        return;
      }
    }

    // Step 3: Fail-fast rawSize check (post-auth, BEFORE buffering body).
    if (message.rawSize > config.maxRawEmailBytes) {
      await cancelActiveReader();
      await rejectPostAuth("oversize_raw_email", latestSizes, collection);
      return;
    }

    // Step 4: Buffer remainder enforcing actual byte ceiling, parse, and release raw buffer.
    const chunks: Uint8Array[] = [rawPrefix];
    let totalBytes = rawPrefix.byteLength;
    rawPrefix = null;
    latestSizes = { rawSize: totalBytes, headerBytes: headerBytesLen };
    if (totalBytes > config.maxRawEmailBytes) {
      await cancelActiveReader();
      await rejectPostAuth("oversize_raw_email", latestSizes, collection);
      return;
    }

    unexpectedErrorCode = "stream_error";
    while (true) {
      const { done, value } = await activeReader.read();
      if (done) break;
      if (value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      latestSizes = { rawSize: totalBytes, headerBytes: headerBytesLen };
      if (totalBytes > config.maxRawEmailBytes) {
        await cancelActiveReader();
        await rejectPostAuth("oversize_raw_email", latestSizes, collection);
        return;
      }
      chunks.push(value);
    }
    activeReader = null;
    unexpectedErrorCode = "internal_error";

    let raw: Uint8Array | null = concatBytes(chunks, totalBytes);
    chunks.length = 0;

    const parseStart = Date.now();
    let email: Email;
    try {
      const parsePromise = PostalMime.parse(toExactArrayBufferOrView(raw), {
        forceRfc822Attachments: true,
        maxNestingDepth: LIMITS.POSTAL_MIME_MAX_NESTING_DEPTH,
        maxPartCount: LIMITS.POSTAL_MIME_MAX_PART_COUNT,
        maxHeadersSize: LIMITS.POSTAL_MIME_MAX_HEADERS_SIZE,
      });
      // Release caller reference before awaiting parse.
      raw = null;
      email = await parsePromise;
    } catch {
      raw = null;
      const parseMs = Date.now() - parseStart;
      latestSizes = { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs };
      await rejectPostAuth("parse_error", latestSizes, collection);
      return;
    }
    const parseMs = Date.now() - parseStart;
    latestSizes = { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs };

    // Cross-check postal-mime parsed addresses and Message-ID against verified headers.
    const parsedFrom =
      email.from &&
      !("group" in email.from) &&
      typeof email.from.address === "string"
        ? email.from.address.trim().toLowerCase()
        : null;
    if (parsedFrom !== verified.from) {
      await rejectPostAuth("from_mismatch", latestSizes, collection);
      return;
    }

    if (verified.mode === "direct") {
      const parsedToList = flattenAddresses(email.to);
      if (!parsedToList.includes(verified.to)) {
        await rejectPostAuth("to_mismatch", latestSizes, collection);
        return;
      }
    }

    const parsedMessageId =
      typeof email.messageId === "string" ? email.messageId.trim() : null;
    if (parsedMessageId !== verified.messageId) {
      await rejectPostAuth("message_id_mismatch", latestSizes, collection);
      return;
    }

    // Unwrap empty-body message/rfc822 forwards (Thunderbird "Forward as Attachment") 1 level deep (direct mode only).
    const toMarkdownFn =
      deps?.toMarkdownFn ??
      (env.AI ? createWorkersAiToMarkdown(env.AI) : undefined);
    const sharedDeadlineMs = Date.now() + LIMITS.TO_MARKDOWN_TOTAL_BUDGET_MS;

    const unwrappedParts =
      verified.mode === "direct" ? extractUnwrappableEmlParts(email) : null;
    if (unwrappedParts !== null) {
      email.attachments.length = 0;

      let itemCount = 0;
      let skippedCount = 0;
      let failedCount = 0;
      let totalAttachmentCount = 0;
      let singleItemId: string | undefined;
      let firstErrorCode: string | undefined;
      let totalContentBytes = 0;
      let totalAttachmentBytes = 0;
      let totalMarkdownBytes = 0;
      let totalAiMs = 0;
      let totalParseMs = parseMs;
      let totalBlobMs = 0;

      for (let i = 0; i < unwrappedParts.length; i++) {
        let partBytes = unwrappedParts[i];
        unwrappedParts[i] = null;
        const importParams: ImportEmlParams = {
          rawBytes: partBytes,
          collection,
          tags: route.tags,
          config,
          doStub,
          blobStore,
          vaultPublicKeyJwk,
          toMarkdownFn,
          deadlineMs: sharedDeadlineMs,
          traceId,
        };
        partBytes = null;

        const partResult = await importRawEml(importParams);
        totalParseMs += partResult.sizes.parseMs ?? 0;
        totalContentBytes += partResult.sizes.contentBytes ?? 0;
        totalAttachmentBytes += partResult.sizes.attachmentBytes ?? 0;
        totalMarkdownBytes += partResult.sizes.markdownBytes ?? 0;
        totalAiMs += partResult.sizes.aiMs ?? 0;
        totalBlobMs += partResult.sizes.blobMs ?? 0;
        latestSizes = {
          rawSize: totalBytes,
          headerBytes: headerBytesLen,
          contentBytes: totalContentBytes,
          attachmentBytes: totalAttachmentBytes,
          markdownBytes: totalMarkdownBytes,
          parseMs: totalParseMs,
          aiMs: totalAiMs,
          blobMs: totalBlobMs,
        };

        if (partResult.ok) {
          if (partResult.status === "imported") {
            itemCount++;
            totalAttachmentCount += partResult.attachmentCount;
            singleItemId = itemCount === 1 ? partResult.id : undefined;
          } else {
            skippedCount++;
          }
        } else {
          failedCount++;
          if (!firstErrorCode) {
            firstErrorCode = partResult.errorCode;
          }
          if (partResult.status >= 500) {
            break;
          }
        }
      }

      if (failedCount > 0) {
        await rejectPostAuth(firstErrorCode!, latestSizes, collection, {
          tagCount: route.tags.length,
          itemCount,
          skippedCount,
          failedCount,
          attachmentCount: totalAttachmentCount,
        });
        return;
      }

      if (itemCount === 0) {
        await rejectPostAuth("duplicate_message_id", latestSizes, collection, {
          tagCount: route.tags.length,
          itemCount: 0,
          skippedCount,
          failedCount: 0,
          attachmentCount: 0,
        });
        return;
      }

      logEvent(config, {
        traceId,
        event: "email.ingest",
        outcome: "ok",
        itemId: singleItemId,
        collection,
        tagCount: route.tags.length,
        itemCount,
        skippedCount,
        attachmentCount: totalAttachmentCount,
        rawSize: totalBytes,
        headerBytes: headerBytesLen,
        contentBytes: totalContentBytes,
        attachmentBytes: totalAttachmentBytes,
        markdownBytes: totalMarkdownBytes,
        parseMs: totalParseMs,
        aiMs: totalAiMs,
        blobMs: totalBlobMs,
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    // Step 5, 6 & 7: Enforce limits, filter attachments, deduplicate, seal sequentially, and persist.
    const createdAt = Date.now();
    const forwardedFrom = extractForwardedFrom(email.text, email.html);
    const extractedForwardedDate = extractForwardedDate(
      email.text,
      email.html,
      createdAt,
    );
    const isAutoForward = verified.mode === "proton_auto_forward";
    const fromForStore = isAutoForward
      ? formatImportFrom(email.from)
      : verified.from;
    const forwardedDate = isAutoForward
      ? (extractedForwardedDate ?? clampEmailDate(email.date, createdAt))
      : extractedForwardedDate;

    const storeResult = await sealAndStoreEmail({
      email,
      collection,
      tags: route.tags,
      from: fromForStore,
      to: verified.to,
      messageId: verified.messageId,
      forwardedFrom,
      forwardedDate,
      createdAt,
      vaultPublicKeyJwk,
      config,
      doStub,
      blobStore,
      baseSizes: latestSizes,
      toMarkdownFn,
      deadlineMs: sharedDeadlineMs,
      traceId,
    });
    latestSizes = storeResult.sizes;
    if (!storeResult.ok) {
      await rejectPostAuth(storeResult.errorCode, latestSizes, collection);
      return;
    }

    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "ok",
      itemId: storeResult.id,
      collection,
      tagCount: route.tags.length,
      attachmentCount: storeResult.attachmentCount,
      rawSize: totalBytes,
      headerBytes: headerBytesLen,
      contentBytes: latestSizes.contentBytes,
      attachmentBytes: latestSizes.attachmentBytes,
      markdownBytes: latestSizes.markdownBytes ?? 0,
      parseMs,
      aiMs: latestSizes.aiMs ?? 0,
      blobMs: latestSizes.blobMs ?? 0,
      durationMs: Date.now() - startedAt,
    });
  } catch {
    if (!rejected) {
      rejected = true;
      message.setReject(GENERIC_REJECT);
    }
    await cancelActiveReader();
    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "reject",
      errorCode: unexpectedErrorCode,
      collection,
      ...latestSizes,
      durationMs: Date.now() - startedAt,
    });
    if (postAuth && doStub) {
      await alertPostAuthError(
        config,
        doStub,
        fetchFn,
        unexpectedErrorCode,
        latestSizes,
      );
    }
  }
}
