import { LIMITS } from "../config";
import { verifySessionToken } from "../crypto";
import { normalizeClientIp } from "../log";
import type { AppConfig } from "../types";

export const HTML_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

export function apiHeaders(extra?: Record<string, string>): Headers {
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

export function htmlHeaders(): Headers {
  return new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": HTML_CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
  });
}

export function jsonOk(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: apiHeaders({ "Content-Type": "application/json" }),
  });
}

export function jsonErr(
  error: string,
  traceId: string,
  status: number,
  extra?: Record<string, unknown>,
): Response {
  return new Response(JSON.stringify({ error, traceId, ...extra }), {
    status,
    headers: apiHeaders({ "Content-Type": "application/json" }),
  });
}

export function assetResponse(content: string, contentType: string): Response {
  return new Response(content, {
    status: 200,
    headers: apiHeaders({ "Content-Type": contentType }),
  });
}

export function renderHtmlPage(params: {
  title: string;
  bodyHtml: string;
  scripts: string[];
}): Response {
  const scriptTags = params.scripts
    .map((src) => `<script src="${src}" defer></script>`)
    .join("");
  const html =
    `<!doctype html><html lang="en"><head>` +
    `<meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="referrer" content="no-referrer">` +
    `<title>${params.title}</title>` +
    `<link rel="stylesheet" href="/assets/app.css">` +
    `</head><body>${params.bodyHtml}${scriptTags}</body></html>`;
  return new Response(html, { status: 200, headers: htmlHeaders() });
}

export function getClientIpBucket(request: Request): string {
  const raw = request.headers.get("CF-Connecting-IP") ?? "";
  return normalizeClientIp(raw) ?? "unknown";
}

export function checkMutatingOriginAndContentType(
  request: Request,
  config: AppConfig,
  requireJson: boolean,
): { ok: true } | { ok: false; status: number; errorCode: string; message: string } {
  const origin = request.headers.get("Origin");
  if (origin !== null && origin !== config.publicOrigin) {
    return {
      ok: false,
      status: 403,
      errorCode: "origin_mismatch",
      message: "Cross-origin request rejected",
    };
  }
  if (requireJson) {
    const rawCt = request.headers.get("Content-Type") ?? "";
    const mediaType = rawCt.split(";")[0].trim().toLowerCase();
    if (mediaType !== "application/json") {
      return {
        ok: false,
        status: 415,
        errorCode: "unsupported_media_type",
        message: "Content-Type must be application/json",
      };
    }
  }
  return { ok: true };
}

export async function readJsonBodyLimited(
  request: Request,
  maxBytes: number = LIMITS.MAX_HTTP_BODY_BYTES,
): Promise<
  | { ok: true; value: unknown }
  | { ok: false; status: 413 | 400; errorCode: string; message: string }
> {
  if (!request.body) {
    return {
      ok: false,
      status: 400,
      errorCode: "invalid_json",
      message: "Request body is required",
    };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return {
          ok: false,
          status: 413,
          errorCode: "body_too_large",
          message: "Request body exceeds 64 KB limit",
        };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(out);
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return {
      ok: false,
      status: 400,
      errorCode: "invalid_json",
      message: "Malformed JSON body",
    };
  }
}

export async function readRawBodyLimited(
  request: Request,
  maxBytes: number,
  opts?: {
    oversizeCode?: string;
    oversizeMessage?: string;
    emptyMessage?: string;
  },
): Promise<
  | { ok: true; bytes: Uint8Array }
  | { ok: false; status: 413 | 400; errorCode: string; message: string }
> {
  const oversizeCode = opts?.oversizeCode ?? "oversize_raw_email";
  const oversizeMessage =
    opts?.oversizeMessage ?? "Email exceeds maximum allowed raw size";
  const emptyMessage = opts?.emptyMessage ?? "Empty .eml body";

  const rawCl = request.headers.get("Content-Length");
  if (rawCl !== null && /^\d+$/.test(rawCl.trim())) {
    const cl = Number(rawCl.trim());
    if (Number.isSafeInteger(cl) && cl > maxBytes) {
      return {
        ok: false,
        status: 413,
        errorCode: oversizeCode,
        message: oversizeMessage,
      };
    }
  }
  if (!request.body) {
    return {
      ok: false,
      status: 400,
      errorCode: "empty_body",
      message: "Request body is required",
    };
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return {
          ok: false,
          status: 413,
          errorCode: oversizeCode,
          message: oversizeMessage,
        };
      }
      chunks.push(value);
    }
  } catch {
    await reader.cancel().catch(() => {});
    return {
      ok: false,
      status: 400,
      errorCode: "stream_error",
      message: "Failed to read request body",
    };
  } finally {
    reader.releaseLock();
  }

  if (total === 0) {
    return {
      ok: false,
      status: 400,
      errorCode: "empty_body",
      message: emptyMessage,
    };
  }

  if (chunks.length === 1) {
    const only = chunks[0];
    chunks.length = 0;
    return { ok: true, bytes: only };
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  chunks.length = 0;
  return { ok: true, bytes: out };
}

export async function verifyBearerSession(
  request: Request,
  config: AppConfig,
): Promise<{ ok: true; expMs: number } | { ok: false }> {
  const auth = request.headers.get("Authorization");
  if (!auth) return { ok: false };
  const match = /^bearer\s+(\S+)$/i.exec(auth.trim());
  if (!match) return { ok: false };
  return verifySessionToken(config.sessionSecret, match[1]);
}
