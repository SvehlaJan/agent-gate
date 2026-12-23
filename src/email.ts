import PostalMime, { type Address, type Email } from "postal-mime";
import { type BlobStore, R2BlobStore } from "./blobs";
import { LIMITS, parseConfig } from "./config";
import {
  buildAad,
  generateUuidV7,
  hmacSha256Hex,
  importAesKey,
  sealBytes,
  sealInboxBody,
  toBase64Url,
} from "./crypto";
import type { GateDO } from "./gate-do";
import {
  extractForwardedFrom,
  sanitizeAttachmentFilename,
  shouldKeepAttachment,
} from "./ingest/forward";
import { routeRecipient } from "./ingest/route";
import { readHeaderBlock, verifyHeaders } from "./ingest/verify";
import { generateTraceId, logEvent } from "./log";
import type {
  AppConfig,
  AttachmentDescriptor,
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
}

interface KeptAttachment {
  index: number;
  filename: string;
  contentType: string;
  bytes: Uint8Array;
  blobKey: string;
}

interface ErrorSizes {
  rawSize?: number;
  headerBytes?: number;
  contentBytes?: number;
  attachmentBytes?: number;
  parseMs?: number;
  blobMs?: number;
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
  if (
    !config.notifyOnErrors ||
    !config.telegramBotToken ||
    !config.telegramChatId
  ) {
    return;
  }
  try {
    const shouldSend = await doStub.shouldSendErrorAlert(
      `email.ingest:${errorCode}`,
    );
    if (!shouldSend) return;

    const parts: string[] = [`⚠️ email.ingest ${errorCode}`];
    if (sizes.rawSize !== undefined) parts.push(`rawSize=${sizes.rawSize}`);
    if (sizes.contentBytes !== undefined) {
      parts.push(`contentBytes=${sizes.contentBytes}`);
    }
    if (sizes.attachmentBytes !== undefined) {
      parts.push(`attachmentBytes=${sizes.attachmentBytes}`);
    }

    const url = `${config.telegramApiBase}/bot${config.telegramBotToken}/sendMessage`;
    await fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: config.telegramChatId,
        text: parts.join(" "),
        link_preview_options: { is_disabled: true },
      }),
    });
  } catch {
    // Notification failures must never crash ingest or hide the rejection.
  }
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
  const config = parseConfig(env);
  const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
  const fetchFn = deps?.fetchFn ?? fetch;
  const doStub =
    deps?.doStub ??
    (env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
      locationHint: config.doLocationHint,
    }) as DurableObjectStub<GateDO>);

  const rejectPreAuth = (
    errorCode: string,
    extra: { headerBytes?: number; headerNames?: string[] } = {},
  ): void => {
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
    collection?: "inbox" | "vault",
  ): Promise<void> => {
    message.setReject(GENERIC_REJECT);
    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "reject",
      errorCode,
      collection,
      ...sizes,
      durationMs: Date.now() - startedAt,
    });
    await alertPostAuthError(config, doStub, fetchFn, errorCode, sizes);
  };

  // Step 1: Stream <= 64 KB headers and verify by header position (pre-auth; NO Telegram alert).
  const headerResult = await readHeaderBlock(message.raw, LIMITS.HEADER_BYTES);
  if (!headerResult.ok) {
    rejectPreAuth(headerResult.errorCode);
    return;
  }

  const verified = verifyHeaders(headerResult.headerBytes, {
    envelopeTo: message.to,
    allowedSenders: config.allowedSenders,
  });
  if (!verified.ok) {
    await cancelReader(headerResult.reader);
    rejectPreAuth(verified.errorCode, {
      headerBytes: headerResult.headerBytes.byteLength,
      headerNames: verified.headerNames,
    });
    return;
  }

  const headerBytesLen = headerResult.headerBytes.byteLength;

  // Step 2: Route recipient (post-auth; reject vault generically in Phase 1).
  const route = routeRecipient(message.to);
  if (!route.ok) {
    await cancelReader(headerResult.reader);
    await rejectPostAuth(route.errorCode, {
      rawSize: message.rawSize,
      headerBytes: headerBytesLen,
    });
    return;
  }

  if (route.collection === "vault") {
    await cancelReader(headerResult.reader);
    await rejectPostAuth(
      "vault_not_configured",
      { rawSize: message.rawSize, headerBytes: headerBytesLen },
      "vault",
    );
    return;
  }

  // Step 3: Fail-fast rawSize check (post-auth, BEFORE buffering body).
  if (message.rawSize > config.maxRawEmailBytes) {
    await cancelReader(headerResult.reader);
    await rejectPostAuth(
      "oversize_raw_email",
      { rawSize: message.rawSize, headerBytes: headerBytesLen },
      "inbox",
    );
    return;
  }

  // Step 4: Buffer remainder enforcing actual byte ceiling, parse, and release raw buffer.
  const chunks: Uint8Array[] = [headerResult.rawPrefix];
  let totalBytes = headerResult.rawPrefix.byteLength;
  if (totalBytes > config.maxRawEmailBytes) {
    await cancelReader(headerResult.reader);
    await rejectPostAuth(
      "oversize_raw_email",
      { rawSize: totalBytes, headerBytes: headerBytesLen },
      "inbox",
    );
    return;
  }

  while (true) {
    const { done, value } = await headerResult.reader.read();
    if (done) break;
    if (value.byteLength === 0) continue;
    totalBytes += value.byteLength;
    if (totalBytes > config.maxRawEmailBytes) {
      await cancelReader(headerResult.reader);
      await rejectPostAuth(
        "oversize_raw_email",
        { rawSize: totalBytes, headerBytes: headerBytesLen },
        "inbox",
      );
      return;
    }
    chunks.push(value);
  }

  let raw: Uint8Array | null = concatBytes(chunks, totalBytes);
  chunks.length = 0;

  const parseStart = Date.now();
  let email: Email;
  try {
    email = await PostalMime.parse(raw, {
      maxNestingDepth: LIMITS.POSTAL_MIME_MAX_NESTING_DEPTH,
      maxPartCount: LIMITS.POSTAL_MIME_MAX_PART_COUNT,
      maxHeadersSize: LIMITS.POSTAL_MIME_MAX_HEADERS_SIZE,
    });
  } catch (err) {
    const parseMs = Date.now() - parseStart;
    const isMaxParts =
      typeof err === "object" &&
      err !== null &&
      "code" in err &&
      (err as { code?: unknown }).code === "EMAXPARTCOUNT";
    await rejectPostAuth(
      isMaxParts ? "too_many_attachments" : "parse_error",
      { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
      "inbox",
    );
    return;
  } finally {
    raw = null;
  }
  const parseMs = Date.now() - parseStart;

  // Cross-check postal-mime parsed addresses and Message-ID against verified headers.
  const parsedFrom =
    email.from && !("group" in email.from) && typeof email.from.address === "string"
      ? email.from.address.trim().toLowerCase()
      : null;
  if (parsedFrom !== verified.from) {
    await rejectPostAuth(
      "from_mismatch",
      { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
      "inbox",
    );
    return;
  }

  const parsedToList = flattenAddresses(email.to);
  if (!parsedToList.includes(verified.to)) {
    await rejectPostAuth(
      "to_mismatch",
      { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
      "inbox",
    );
    return;
  }

  const parsedMessageId =
    typeof email.messageId === "string" ? email.messageId.trim() : null;
  if (parsedMessageId !== verified.messageId) {
    await rejectPostAuth(
      "message_id_mismatch",
      { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
      "inbox",
    );
    return;
  }

  // Step 5: Enforce limits, filter attachments, and pre-check duplicate Message-ID.
  const rawSubject = email.subject ?? "";
  if (rawSubject.length > LIMITS.MAX_SUBJECT_CHARS) {
    await rejectPostAuth(
      "subject_too_long",
      { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
      "inbox",
    );
    return;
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
      await rejectPostAuth(
        "too_many_attachments",
        { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
        "inbox",
      );
      return;
    }

    if (att.filename && att.filename.length > LIMITS.MAX_FILENAME_CHARS) {
      await rejectPostAuth(
        "filename_too_long",
        { rawSize: totalBytes, headerBytes: headerBytesLen, parseMs },
        "inbox",
      );
      return;
    }

    if (bytes.byteLength > LIMITS.MAX_ATTACHMENT_BYTES) {
      await rejectPostAuth(
        "oversize_attachment",
        {
          rawSize: totalBytes,
          headerBytes: headerBytesLen,
          attachmentBytes: bytes.byteLength,
          parseMs,
        },
        "inbox",
      );
      return;
    }

    const index = kept.length;
    const contentType =
      att.mimeType.split(";")[0].trim().toLowerCase() ||
      "application/octet-stream";
    kept.push({
      index,
      filename: sanitizeAttachmentFilename(att.filename ?? undefined, index),
      contentType,
      bytes,
      blobKey: `inbox/${itemId}/${index}`,
    });
    attachmentBytes += bytes.byteLength;
  }

  const createdAt = Date.now();
  const dateStr = email.date ?? new Date(createdAt).toISOString();
  const forwardedFrom = extractForwardedFrom(email.text, email.html);

  const descriptors: AttachmentDescriptor[] = kept.map((att) => ({
    index: att.index,
    filename: att.filename,
    content_type: att.contentType,
    size: att.bytes.byteLength,
    blob_key: att.blobKey,
    iv: PLACEHOLDER_IV_12B,
  }));

  const content: ItemContent = {
    headers: {
      from: verified.from,
      to: verified.to,
      subject: rawSubject,
      date: dateStr,
      message_id: verified.messageId,
    },
    forwarded_from: forwardedFrom,
    text: email.text ?? null,
    html: email.html ?? null,
    attachments: descriptors,
  };

  // Exact byte length before uploading blobs (real 12-byte base64url IVs are always 16 chars).
  const contentBytes = encoder.encode(JSON.stringify(content)).byteLength;
  if (contentBytes > LIMITS.MAX_CONTENT_BYTES) {
    await rejectPostAuth(
      "oversize_content",
      {
        rawSize: totalBytes,
        headerBytes: headerBytesLen,
        contentBytes,
        attachmentBytes,
        parseMs,
      },
      "inbox",
    );
    return;
  }

  const messageIdHmac = await hmacSha256Hex(
    config.sessionSecret,
    `mid:inbox:${verified.messageId}`,
  );
  if (await doStub.hasMessageId(messageIdHmac)) {
    await rejectPostAuth(
      "duplicate_message_id",
      {
        rawSize: totalBytes,
        headerBytes: headerBytesLen,
        contentBytes,
        attachmentBytes,
        parseMs,
      },
      "inbox",
    );
    return;
  }

  // Step 6: Seal and upload kept attachments sequentially (never Promise.all).
  const blobStart = Date.now();
  const inboxKey = await importAesKey(config.inboxKeyBytes, ["encrypt"]);
  const uploadedKeys: string[] = [];

  for (let i = 0; i < kept.length; i++) {
    const att = kept[i];
    try {
      const aad = buildAad({
        alg: "A256GCM",
        id: itemId,
        collection: "inbox",
        part: `att:${i}`,
      });
      const { iv, ciphertext } = await sealBytes(inboxKey, att.bytes, aad);
      await blobStore.put(att.blobKey, ciphertext);
      uploadedKeys.push(att.blobKey);
      descriptors[i].iv = toBase64Url(iv);
    } catch {
      const blobMs = Date.now() - blobStart;
      await rollbackBlobs(blobStore, uploadedKeys);
      await rejectPostAuth(
        "blob_put_failed",
        {
          rawSize: totalBytes,
          headerBytes: headerBytesLen,
          contentBytes,
          attachmentBytes,
          parseMs,
          blobMs,
        },
        "inbox",
      );
      return;
    }
  }
  const blobMs = Date.now() - blobStart;

  // Step 7: Seal body and persist atomically in GateDO; roll back blobs on any failure.
  const sealedBody = await sealInboxBody(inboxKey, itemId, JSON.stringify(content));
  const metadata: ItemMetadata = {
    from: verified.from,
    forwarded_from: forwardedFrom,
    subject: rawSubject,
    date: dateStr,
    attachments: kept.map((att) => ({
      index: att.index,
      filename: att.filename,
      content_type: att.contentType,
      size: att.bytes.byteLength,
    })),
  };

  let putResult: { ok: true } | { ok: false; errorCode: "duplicate_message_id" };
  try {
    putResult = await doStub.putItem({
      id: itemId,
      collection: "inbox",
      tags: route.tags,
      metadata,
      summary: null,
      messageIdHmac,
      attachmentCount: kept.length,
      createdAt,
      body: sealedBody,
    });
  } catch {
    await rollbackBlobs(blobStore, uploadedKeys);
    await rejectPostAuth(
      "store_failed",
      {
        rawSize: totalBytes,
        headerBytes: headerBytesLen,
        contentBytes,
        attachmentBytes,
        parseMs,
        blobMs,
      },
      "inbox",
    );
    return;
  }

  if (!putResult.ok) {
    await rollbackBlobs(blobStore, uploadedKeys);
    await rejectPostAuth(
      putResult.errorCode,
      {
        rawSize: totalBytes,
        headerBytes: headerBytesLen,
        contentBytes,
        attachmentBytes,
        parseMs,
        blobMs,
      },
      "inbox",
    );
    return;
  }

  logEvent(config, {
    traceId,
    event: "email.ingest",
    outcome: "ok",
    itemId,
    collection: "inbox",
    tagCount: route.tags.length,
    attachmentCount: kept.length,
    rawSize: totalBytes,
    headerBytes: headerBytesLen,
    contentBytes,
    attachmentBytes,
    parseMs,
    blobMs,
    durationMs: Date.now() - startedAt,
  });
}
