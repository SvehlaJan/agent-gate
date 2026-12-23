import PostalMime, { type Address, type Email } from "postal-mime";
import { type BlobStore, R2BlobStore } from "./blobs";
import { LIMITS, parseConfig } from "./config";
import {
  buildAad,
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
  size: number;
  bytes: Uint8Array | null;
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
  const botToken = config.telegramBotToken.trim();
  const chatId = config.telegramChatId.trim();
  if (!config.notifyOnErrors || !botToken || !chatId) {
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

    const url = `${config.telegramApiBase}/bot${botToken}/sendMessage`;
    const res = await fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text: parts.join(" "),
        link_preview_options: { is_disabled: true },
      }),
      signal: AbortSignal.timeout(5000),
    });
    await res.body?.cancel().catch(() => {});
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
  const uploadedKeys: string[] = [];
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
  ): Promise<void> => {
    rejected = true;
    message.setReject(GENERIC_REJECT);
    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "reject",
      errorCode,
      collection: col,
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

    // Step 2: Route recipient (post-auth; reject vault generically in Phase 1).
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

    const parsedToList = flattenAddresses(email.to);
    if (!parsedToList.includes(verified.to)) {
      await rejectPostAuth("to_mismatch", latestSizes, collection);
      return;
    }

    const parsedMessageId =
      typeof email.messageId === "string" ? email.messageId.trim() : null;
    if (parsedMessageId !== verified.messageId) {
      await rejectPostAuth("message_id_mismatch", latestSizes, collection);
      return;
    }

    // Step 5: Enforce limits, filter attachments, and pre-check duplicate Message-ID.
    const rawSubject = email.subject ?? "";
    if (rawSubject.length > LIMITS.MAX_SUBJECT_CHARS) {
      await rejectPostAuth("subject_too_long", latestSizes, collection);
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
        email.attachments.length = 0;
        await rejectPostAuth("too_many_attachments", latestSizes, collection);
        return;
      }

      if (att.filename && att.filename.length > LIMITS.MAX_FILENAME_CHARS) {
        email.attachments.length = 0;
        await rejectPostAuth("filename_too_long", latestSizes, collection);
        return;
      }

      if (bytes.byteLength > LIMITS.MAX_ATTACHMENT_BYTES) {
        email.attachments.length = 0;
        latestSizes = {
          rawSize: totalBytes,
          headerBytes: headerBytesLen,
          attachmentBytes: bytes.byteLength,
          parseMs,
        };
        await rejectPostAuth("oversize_attachment", latestSizes, collection);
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
        size: bytes.byteLength,
        bytes,
        blobKey: `${collection}/${itemId}/${index}`,
      });
      attachmentBytes += bytes.byteLength;
    }
    // Release parsed attachment buffers now that kept owns the references.
    email.attachments.length = 0;

    const createdAt = Date.now();
    const parsedDateMs =
      typeof email.date === "string" ? Date.parse(email.date) : Number.NaN;
    const dateStr = Number.isFinite(parsedDateMs)
      ? new Date(parsedDateMs).toISOString()
      : new Date(createdAt).toISOString();
    const forwardedFrom = extractForwardedFrom(email.text, email.html);

    const descriptors: AttachmentDescriptor[] = kept.map((att) => ({
      index: att.index,
      filename: att.filename,
      content_type: att.contentType,
      size: att.size,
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
    latestSizes = {
      rawSize: totalBytes,
      headerBytes: headerBytesLen,
      contentBytes,
      attachmentBytes,
      parseMs,
    };
    if (contentBytes > LIMITS.MAX_CONTENT_BYTES) {
      await rejectPostAuth("oversize_content", latestSizes, collection);
      return;
    }

    const messageIdHmac = await hmacSha256Hex(
      config.sessionSecret,
      `mid:${collection}:${verified.messageId}`,
    );
    if (await doStub.hasMessageId(messageIdHmac)) {
      await rejectPostAuth("duplicate_message_id", latestSizes, collection);
      return;
    }

    // Step 6 & 7: Seal attachments sequentially (never Promise.all), then body/summary, and persist.
    const metadata: ItemMetadata = {
      from: verified.from,
      forwarded_from: forwardedFrom,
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
          latestSizes = { ...latestSizes, blobMs };
          await rollbackBlobs(blobStore, uploadedKeys);
          await rejectPostAuth("blob_put_failed", latestSizes, collection);
          return;
        }
      }

      const blobMs = Date.now() - blobStart;
      latestSizes = { ...latestSizes, blobMs };

      if (collection === "vault") {
        const sealedBody = await sealVaultBody(
          sealKey,
          itemId,
          JSON.stringify(content),
        );
        const sealedSummary = await sealVaultSummary(
          sealKey,
          itemId,
          wrappedKey!,
          JSON.stringify(metadata),
        );
        putInput = {
          id: itemId,
          collection: "vault",
          tags: route.tags,
          metadata: null,
          summary: sealedSummary,
          messageIdHmac,
          attachmentCount: kept.length,
          createdAt,
          body: sealedBody,
        };
      } else {
        const sealedBody = await sealInboxBody(
          sealKey,
          itemId,
          JSON.stringify(content),
        );
        putInput = {
          id: itemId,
          collection: "inbox",
          tags: route.tags,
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

    const blobMs = latestSizes.blobMs ?? 0;
    let putResult:
      | { ok: true }
      | { ok: false; errorCode: "duplicate_message_id" };
    try {
      putResult = await doStub.putItem(putInput);
    } catch {
      await rollbackBlobs(blobStore, uploadedKeys);
      await rejectPostAuth("store_failed", latestSizes, collection);
      return;
    }

    if (!putResult.ok) {
      await rollbackBlobs(blobStore, uploadedKeys);
      await rejectPostAuth(putResult.errorCode, latestSizes, collection);
      return;
    }

    logEvent(config, {
      traceId,
      event: "email.ingest",
      outcome: "ok",
      itemId,
      collection,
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
  } catch {
    if (!rejected) {
      rejected = true;
      message.setReject(GENERIC_REJECT);
    }
    await cancelActiveReader();
    if (blobStore && uploadedKeys.length > 0) {
      await rollbackBlobs(blobStore, uploadedKeys);
    }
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
