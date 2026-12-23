import { LIMITS } from "../config";

const TEXT_SCAN_CHARS = 2048;
const HTML_RAW_PREFIX_CHARS = 16 * 1024;
const HTML_TEXT_SCAN_CHARS = 2048;
const FORWARD_HEADER_WINDOW_CHARS = 512;
const MAX_FORWARDED_FROM_CHARS = 500;
const MAX_EXTENSION_CHARS = 16;

const FORWARD_MARKER_RE = /(?:forwarded message|original message)/i;
const FROM_LINE_RE = /^[ \t]*from:[ \t]*(.+)$/im;
const HTML_ENTITY_RE =
  /&(?:(lt)|(gt)|(amp)|(quot)|(apos)|(nbsp)|#(\d+)|#x([0-9a-f]+));/gi;

const INLINE_TEXT_MIMES = new Set([
  "text/calendar",
  "text/plain",
  "text/csv",
  "application/json",
  "text/xml",
]);

const INLINE_TEXT_EXTS = new Set([".ics", ".txt", ".csv", ".json"]);

function decodeHtmlEntities(input: string): string {
  return input.replace(
    HTML_ENTITY_RE,
    (match, lt, gt, amp, quot, apos, nbsp, dec, hex) => {
      if (lt) return "<";
      if (gt) return ">";
      if (amp) return "&";
      if (quot) return '"';
      if (apos) return "'";
      if (nbsp) return " ";
      if (dec || hex) {
        const cp = dec ? Number.parseInt(dec, 10) : Number.parseInt(hex, 16);
        if (Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      return match;
    },
  );
}

function stripHtmlPrefix(html: string): string {
  const prefix = html.slice(0, HTML_RAW_PREFIX_CHARS);
  const withoutBlocks = prefix
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/?(?:p|div|tr|li|h[1-6]|blockquote)\b[^>]*>/gi, "\n")
    .replace(/<[^>]*>/g, "");
  return decodeHtmlEntities(withoutBlocks).slice(0, HTML_TEXT_SCAN_CHARS);
}

function findForwardedFromInText(content: string): string | null {
  const markerMatch = FORWARD_MARKER_RE.exec(content);
  if (!markerMatch) return null;

  const afterMarker = content.slice(
    markerMatch.index + markerMatch[0].length,
    markerMatch.index + markerMatch[0].length + FORWARD_HEADER_WINDOW_CHARS,
  );
  const fromMatch = FROM_LINE_RE.exec(afterMarker);
  if (!fromMatch) return null;

  const cleaned = fromMatch[1]
    .replace(/[\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, MAX_FORWARDED_FROM_CHARS);
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Best-effort extraction of the original sender `From:` line inside a
 * forwarded email header block (docs/ARCHITECTURE.md §3).
 */
export function extractForwardedFrom(
  text: string | null | undefined,
  html: string | null | undefined,
): string | null {
  if (text) {
    const fromText = findForwardedFromInText(text.slice(0, TEXT_SCAN_CHARS));
    if (fromText !== null) return fromText;
  }
  if (html) {
    return findForwardedFromInText(stripHtmlPrefix(html));
  }
  return null;
}

/**
 * Drop small inline cid images (< 50 KB) such as signature logos and tracking
 * pixels; keep all other attachments (docs/ARCHITECTURE.md §3).
 */
export function shouldKeepAttachment(att: {
  mimeType?: string;
  disposition?: string | null;
  contentId?: string;
  size: number;
}): boolean {
  const mime = (att.mimeType ?? "").split(";")[0].trim().toLowerCase();
  const disposition = (att.disposition ?? "").trim().toLowerCase();
  const hasContentId = Boolean(att.contentId && att.contentId.trim().length > 0);

  if (
    disposition === "inline" &&
    mime.startsWith("image/") &&
    hasContentId &&
    att.size < LIMITS.DROP_CID_IMAGE_BYTES
  ) {
    return false;
  }
  return true;
}

/**
 * True when an attachment is eligible for inline UTF-8 delivery in MCP
 * responses (docs/ARCHITECTURE.md §3).
 */
export function isInlineTextAttachment(att: {
  filename: string;
  content_type: string;
  size: number;
}): boolean {
  if (att.size < 0 || att.size > LIMITS.INLINE_ATTACHMENT_BYTES) {
    return false;
  }

  const mime = (att.content_type ?? "").split(";")[0].trim().toLowerCase();
  if (INLINE_TEXT_MIMES.has(mime)) {
    return true;
  }

  if (mime === "" || mime === "application/octet-stream") {
    const lowerName = att.filename.trim().toLowerCase();
    const dotIdx = lowerName.lastIndexOf(".");
    if (dotIdx >= 0 && INLINE_TEXT_EXTS.has(lowerName.slice(dotIdx))) {
      return true;
    }
  }

  return false;
}

/**
 * Produce a safe ASCII basename for `Content-Disposition: attachment; filename="..."`
 * (docs/ARCHITECTURE.md §9).
 */
export function sanitizeAttachmentFilename(
  name: string | undefined,
  fallbackIndex: number,
): string {
  const fallback = `attachment-${fallbackIndex}.bin`;
  if (!name) return fallback;

  const normalized = name.replace(/\\/g, "/");
  const lastSlash = normalized.lastIndexOf("/");
  const base = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized;

  let cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/[^\x20-\x7e]/g, "")
    .replace(/["\\;]/g, "")
    .replace(/\.{2,}/g, ".")
    .replace(/^[.\s]+/, "")
    .trim();

  if (cleaned.length === 0) return fallback;

  if (cleaned.length > LIMITS.MAX_FILENAME_CHARS) {
    const lastDot = cleaned.lastIndexOf(".");
    if (lastDot > 0 && cleaned.length - lastDot <= MAX_EXTENSION_CHARS) {
      const ext = cleaned.slice(lastDot);
      cleaned = cleaned.slice(0, LIMITS.MAX_FILENAME_CHARS - ext.length) + ext;
    } else {
      cleaned = cleaned.slice(0, LIMITS.MAX_FILENAME_CHARS);
    }
    cleaned = cleaned.trim();
  }

  return cleaned.length > 0 ? cleaned : fallback;
}
