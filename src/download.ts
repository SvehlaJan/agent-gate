import { type BlobStore, R2BlobStore } from "./blobs";
import { parseConfig } from "./config";
import { buildAad, fromBase64Url, importAesKey, openBytes } from "./crypto";
import type { GateDO } from "./gate-do";
import { sanitizeAttachmentFilename } from "./ingest/forward";
import { computeIpTag, logEvent } from "./log";
import { sendThrottledErrorAlert } from "./telegram";
import type { AppConfig, Env } from "./types";

export interface DownloadDeps {
  blobStore?: BlobStore;
  fetchFn?: typeof fetch;
}

const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const MIME_TOKEN_RE =
  /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/;
const MAX_CONTENT_TYPE_CHARS = 127;

function baseSecurityHeaders(extra?: Record<string, string>): Headers {
  const h = new Headers({
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      h.set(k, v);
    }
  }
  return h;
}

function jsonError(error: string, traceId: string, status: number): Response {
  return new Response(JSON.stringify({ error, traceId }), {
    status,
    headers: baseSecurityHeaders({ "Content-Type": "application/json" }),
  });
}

function sanitizeContentType(raw: string | undefined): string {
  if (!raw || /[\r\n\0]/.test(raw)) {
    return "application/octet-stream";
  }
  const mediaType = raw.split(";")[0].trim().toLowerCase();
  if (
    mediaType.length === 0 ||
    mediaType.length > MAX_CONTENT_TYPE_CHARS ||
    !MIME_TOKEN_RE.test(mediaType)
  ) {
    return "application/octet-stream";
  }
  return mediaType;
}

export async function handleDownload(
  request: Request,
  token: string,
  env: Env,
  traceId: string,
  deps?: DownloadDeps,
): Promise<Response> {
  const startedAt = Date.now();
  const fetchFn = deps?.fetchFn ?? fetch;
  let config: AppConfig;
  try {
    config = parseConfig(env);
  } catch {
    logEvent(
      { logEnabled: env.LOG_ENABLED?.trim().toLowerCase() !== "false" },
      {
        traceId,
        event: "attachment.download",
        outcome: "reject",
        errorCode: "internal_error",
        status: 500,
        durationMs: Date.now() - startedAt,
      },
    );
    return jsonError("Internal server error", traceId, 500);
  }

  const ipTag = await computeIpTag(config.sessionSecret, request);

  // Never burn tokens on HEAD, POST, or any method other than GET.
  if (request.method !== "GET") {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "method_not_allowed",
      status: 405,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return new Response(null, {
      status: 405,
      headers: baseSecurityHeaders({ Allow: "GET" }),
    });
  }

  if (!TOKEN_RE.test(token)) {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "invalid_token",
      status: 404,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonError("Not found", traceId, 404);
  }

  const doStub = env.GATE_DO.get(env.GATE_DO.idFromName("gate"), {
    locationHint: config.doLocationHint,
  }) as DurableObjectStub<GateDO>;

  const claim = await doStub.claimDownloadToken(token);
  if (claim.status === "disabled") {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "agents_disabled",
      status: 403,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonError("Agents are disabled", traceId, 403);
  }
  if (claim.status === "not_found") {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "token_not_found",
      status: 404,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonError("Not found", traceId, 404);
  }

  const { meta } = claim;
  const blobStore = deps?.blobStore ?? new R2BlobStore(env.BLOBS);
  const blobStart = Date.now();
  let ciphertext: Uint8Array | null;
  try {
    ciphertext = await blobStore.get(meta.blobKey);
  } catch {
    const blobMs = Date.now() - blobStart;
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "blob_get_failed",
      agentId: meta.agentId,
      itemId: meta.itemId,
      collection: meta.collection,
      blobMs,
      status: 500,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    await sendThrottledErrorAlert(
      config,
      doStub,
      { event: "attachment.download", errorCode: "blob_get_failed" },
      fetchFn,
    );
    return jsonError("Internal server error", traceId, 500);
  }
  const blobMs = Date.now() - blobStart;

  if (ciphertext === null) {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "blob_not_found",
      agentId: meta.agentId,
      itemId: meta.itemId,
      collection: meta.collection,
      blobMs,
      status: 404,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    return jsonError("Not found", traceId, 404);
  }

  let vaultItemKeyBytes: Uint8Array | null = null;
  let plaintext: Uint8Array;
  try {
    const isInbox = meta.collection === "inbox";
    if (!isInbox && !meta.itemKey) {
      throw new Error("Missing vault item key");
    }
    const rawKey = isInbox
      ? config.inboxKeyBytes
      : (vaultItemKeyBytes = fromBase64Url(meta.itemKey!));
    const alg = isInbox ? "A256GCM" : "RSA-OAEP-256+A256GCM";
    const key = await importAesKey(rawKey, ["decrypt"]);
    const aad = buildAad({
      alg,
      id: meta.itemId,
      collection: meta.collection,
      part: `att:${meta.attIndex}`,
    });
    plaintext = await openBytes(key, fromBase64Url(meta.iv), ciphertext, aad);
  } catch {
    logEvent(config, {
      traceId,
      event: "attachment.download",
      outcome: "reject",
      errorCode: "decrypt_failed",
      agentId: meta.agentId,
      itemId: meta.itemId,
      collection: meta.collection,
      blobMs,
      status: 500,
      ipTag,
      durationMs: Date.now() - startedAt,
    });
    await sendThrottledErrorAlert(
      config,
      doStub,
      { event: "attachment.download", errorCode: "decrypt_failed" },
      fetchFn,
    );
    return jsonError("Internal server error", traceId, 500);
  } finally {
    vaultItemKeyBytes?.fill(0);
  }

  const safeFilename = sanitizeAttachmentFilename(meta.filename, meta.attIndex);
  const safeContentType = sanitizeContentType(meta.contentType);

  logEvent(config, {
    traceId,
    event: "attachment.download",
    outcome: "ok",
    agentId: meta.agentId,
    itemId: meta.itemId,
    collection: meta.collection,
    attachmentBytes: plaintext.byteLength,
    blobMs,
    status: 200,
    ipTag,
    durationMs: Date.now() - startedAt,
  });

  return new Response(plaintext, {
    status: 200,
    headers: baseSecurityHeaders({
      "Content-Type": safeContentType,
      "Content-Disposition": `attachment; filename="${safeFilename}"`,
      "Content-Security-Policy": "default-src 'none'; sandbox",
    }),
  });
}
