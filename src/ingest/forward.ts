import { LIMITS } from "../config";
import { parseStrictIso8601 } from "../date";

const TEXT_SCAN_CHARS = 2048;
const HTML_RAW_PREFIX_CHARS = 64 * 1024;
const HTML_TEXT_SCAN_CHARS = 2048;
const FORWARD_HEADER_WINDOW_CHARS = 1024;
const MAX_FORWARDED_FROM_CHARS = 500;
const MAX_FORWARDED_DATE_CHARS = 128;
const MAX_EXTENSION_CHARS = 16;

const FORWARD_MARKER_RE =
  /(?:forwarded message|original message|přeposlaná zpráva|původní zpráva|začátek přepos[ií]?lané zprávy)/i;
const FROM_LINE_RE = /^[ \t>]*(?:from|od|odesílatel):[ \t]*(.+)$/im;
const DATE_LINE_RE = /^[ \t>]*(?:date|sent|datum|odesláno):[ \t]*(.+)$/im;
const AMBIGUOUS_SLASH_DATE_RE = /^\d{1,2}\/\d{1,2}\/\d{4}\b/;
const SPACE_ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[ \t]*(Z|[+-]\d{2}:?\d{2}))?$/i;
const EU_NUMERIC_DATE_RE =
  /^(?:(?:po|út|st|čt|pá|so|ne|mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday|pondělí|úterý|středa|čtvrtek|pátek|sobota|neděle)\.?,?[ \t]+)?(\d{1,2})\.[ \t]*(\d{1,2})\.[ \t]*(\d{4})(?:(?:[ \t]+ve?|,?[ \t]+at|,)?[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/i;
const CZECH_MONTH_DATE_RE =
  /^(?:(?:po|út|st|čt|pá|so|ne|pondělí|úterý|středa|čtvrtek|pátek|sobota|neděle)\.?,?[ \t]+)?(\d{1,2})\.[ \t]*([a-záčďéěíňóřšťúůýž]+)[ \t]+(\d{4})(?:(?:[ \t]+ve?|,)?[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/i;
const EN_MONTH_FIRST_RE =
  /^(?:on[ \t]+)?(?:(?:mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\.?,?[ \t]+)?([a-z]+)[ \t]+(\d{1,2})(?:st|nd|rd|th)?,?[ \t]+(\d{4})(?:(?:,?[ \t]+at|,)?[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[ \t]*(am|pm))?)?$/i;
const EN_DAY_FIRST_RE =
  /^(?:on[ \t]+)?(?:(?:mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\.?,?[ \t]+)?(\d{1,2})(?:st|nd|rd|th)?[ \t]+([a-z]+),?[ \t]+(\d{4})(?:(?:,?[ \t]+at|,)?[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:[ \t]*(am|pm))?)?$/i;
const HTML_ENTITY_RE =
  /&(?:(lt)|(gt)|(amp)|(quot)|(apos)|(nbsp)|#(\d+)|#x([0-9a-f]+));/gi;

const CZECH_MONTHS: Readonly<Record<string, number>> = Object.freeze({
  ledna: 1,
  leden: 1,
  února: 2,
  únor: 2,
  března: 3,
  březen: 3,
  dubna: 4,
  duben: 4,
  května: 5,
  květen: 5,
  června: 6,
  červen: 6,
  července: 7,
  červenec: 7,
  srpna: 8,
  srpen: 8,
  září: 9,
  října: 10,
  říjen: 10,
  listopadu: 11,
  listopad: 11,
  prosince: 12,
  prosinec: 12,
});

const EN_MONTHS: Readonly<Record<string, number>> = Object.freeze({
  jan: 1,
  january: 1,
  feb: 2,
  february: 2,
  mar: 3,
  march: 3,
  apr: 4,
  april: 4,
  may: 5,
  jun: 6,
  june: 6,
  jul: 7,
  july: 7,
  aug: 8,
  august: 8,
  sep: 9,
  sept: 9,
  september: 9,
  oct: 10,
  october: 10,
  nov: 11,
  november: 11,
  dec: 12,
  december: 12,
});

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

function stripRawTagBlock(input: string, tagName: string): string {
  const lower = input.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const open = `<${tagName}`;
  const close = `</${tagName}`;
  let out = "";
  let pos = 0;

  while (pos < input.length) {
    const start = lower.indexOf(open, pos);
    if (start === -1) {
      out += input.slice(pos);
      break;
    }

    const next = lower[start + open.length];
    if (next !== undefined && next !== ">" && next !== "/" && !/\s/.test(next)) {
      out += input.slice(pos, start + open.length);
      pos = start + open.length;
      continue;
    }

    out += input.slice(pos, start);
    if (next === undefined) {
      break;
    }

    const openEnd = lower.indexOf(">", start + open.length);
    if (openEnd === -1) {
      break;
    }

    let searchPos = openEnd + 1;
    let nextPos = input.length;
    while (searchPos < lower.length) {
      const closeStart = lower.indexOf(close, searchPos);
      if (closeStart === -1) {
        break;
      }
      let i = closeStart + close.length;
      while (i < lower.length && /\s/.test(lower[i])) {
        i++;
      }
      if (i < lower.length && lower[i] === ">") {
        nextPos = i + 1;
        break;
      }
      searchPos = i;
    }
    pos = nextPos;
  }

  return out;
}

function stripHtmlComments(input: string): string {
  let out = "";
  let pos = 0;

  while (pos < input.length) {
    const start = input.indexOf("<!--", pos);
    if (start === -1) {
      out += input.slice(pos);
      break;
    }
    out += input.slice(pos, start);
    const end = input.indexOf("-->", start + 4);
    if (end === -1) {
      break;
    }
    pos = end + 3;
  }

  return out;
}

const LEAKED_HEADER_SCAN_CHARS = 16 * 1024;
const LEAKED_HTML_DOC_START_RE =
  /(?:^|\r?\n)\r?\n[ \t]*(?=<(?:!doctype\b|html\b))/i;
const LEAKED_HTML_TAG_RE =
  /<(?:!doctype|html|head|body|div|p|span|table|br|a|img|style|script)\b/i;
const LEAKED_MAIL_HEADER_RE =
  /(?:(?:^|\r?\n)(?:X-[A-Za-z0-9-]+|Received|DKIM-Signature|ARC-[A-Za-z0-9-]+|Authentication-Results|Return-Path|Delivered-To|MIME-Version|Content-Type|Content-Transfer-Encoding|Message-ID|Date|From|To|Subject)|X-Pm-[A-Za-z0-9-]+):[ \t]/i;

/**
 * Strips leaked mail header blocks (e.g., `X-Pm-*` headers after an SMTP
 * 998-byte hard-wrapped header continuation without leading whitespace) that
 * precede `<!doctype html>` / `<html>`.
 */
export function stripLeakedHtmlHeaderPrefix(html: string): string {
  const head = html.slice(0, LEAKED_HEADER_SCAN_CHARS);
  const match = LEAKED_HTML_DOC_START_RE.exec(head);
  if (!match) return html;
  const prefix = head.slice(0, match.index);
  if (prefix.trim().length === 0) return html;
  if (LEAKED_HTML_TAG_RE.test(prefix)) return html;
  if (!LEAKED_MAIL_HEADER_RE.test(prefix)) return html;
  return html.slice(match.index + match[0].length);
}

/**
 * Linear, non-backtracking HTML-to-plain-text stripper for safe text-only
 * previews (docs/designs/items-triage-and-retention.md §4.2, §4.4).
 */
export function stripHtmlToText(html: string, maxChars: number): string {
  const cleanedHtml = stripLeakedHtmlHeaderPrefix(html);
  const maxRawChars = Math.min(
    cleanedHtml.length,
    Math.max(maxChars * 4, 64 * 1024),
  );
  const prefix = cleanedHtml.slice(0, maxRawChars);
  const withoutBlocks = stripHtmlComments(
    stripRawTagBlock(stripRawTagBlock(prefix, "script"), "style"),
  )
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/?(?:p|div|tr|li|h[1-6]|blockquote)\b[^<>]*>/gi, "\n")
    .replace(/<[^<>]*>/g, "");
  const decoded = decodeHtmlEntities(withoutBlocks)
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return decoded.slice(0, maxChars);
}

function stripHtmlPrefix(html: string): string {
  const prefix = stripLeakedHtmlHeaderPrefix(html).slice(0, HTML_RAW_PREFIX_CHARS);
  const withoutBlocks = stripHtmlComments(
    stripRawTagBlock(stripRawTagBlock(prefix, "script"), "style"),
  )
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/?(?:p|div|tr|li|h[1-6]|blockquote)\b[^<>]*>/gi, "\n")
    .replace(/<[^<>]*>/g, "");
  return decodeHtmlEntities(withoutBlocks).slice(0, HTML_TEXT_SCAN_CHARS);
}

function findForwardHeaderWindow(content: string): string | null {
  const markerMatch = FORWARD_MARKER_RE.exec(content);
  if (!markerMatch) return null;
  return content.slice(
    markerMatch.index + markerMatch[0].length,
    markerMatch.index + markerMatch[0].length + FORWARD_HEADER_WINDOW_CHARS,
  );
}

function findForwardedFromInText(content: string): string | null {
  const afterMarker = findForwardHeaderWindow(content);
  if (!afterMarker) return null;
  const fromMatch = FROM_LINE_RE.exec(afterMarker);
  if (!fromMatch) return null;

  const cleaned = fromMatch[1]
    .replace(/[\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, MAX_FORWARDED_FROM_CHARS);
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * Best-effort extraction of the original sender `From:` / `Od:` line inside a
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

function buildValidUtcMs(
  year: number,
  month: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
): number | null {
  if (
    year < LIMITS.MIN_FORWARDED_DATE_YEAR ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return null;
  }
  const ts = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(ts);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  return ts;
}

const TRAILING_NUMERIC_TZ_RE =
  /[ \t]+(?:(?:GMT|UTC)[ \t]*)?([+-])(\d{1,2})(?::?(\d{2}))?$/i;
const TRAILING_ABBR_TZ_RE = /[ \t]+(Z|[A-ZČ]{2,5})$/;
const FIXED_TZ_OFFSETS: Readonly<Record<string, number>> = Object.freeze({
  Z: 0,
  UTC: 0,
  GMT: 0,
  UT: 0,
  WET: 0,
  CET: 60,
  SEČ: 60,
  WEST: 60,
  CEST: 120,
  SELČ: 120,
  EET: 120,
  EEST: 180,
});

function extractTrailingTimezone(input: string): {
  body: string;
  offsetMinutes: number | null;
} {
  const numMatch = TRAILING_NUMERIC_TZ_RE.exec(input);
  if (numMatch) {
    const sign = numMatch[1] === "-" ? -1 : 1;
    const hours = Number(numMatch[2]);
    const mins = numMatch[3] ? Number(numMatch[3]) : 0;
    const total = hours * 60 + mins;
    if (hours <= 14 && mins <= 59 && total <= 14 * 60) {
      return {
        body: input.slice(0, numMatch.index).trimEnd(),
        offsetMinutes: sign * total,
      };
    }
  }

  const abbrMatch = TRAILING_ABBR_TZ_RE.exec(input);
  if (abbrMatch) {
    const token = abbrMatch[1];
    if (token !== "AM" && token !== "PM") {
      const offsetMinutes = Object.prototype.hasOwnProperty.call(
        FIXED_TZ_OFFSETS,
        token,
      )
        ? FIXED_TZ_OFFSETS[token]
        : null;
      return {
        body: input.slice(0, abbrMatch.index).trimEnd(),
        offsetMinutes,
      };
    }
  }

  return { body: input, offsetMinutes: null };
}

function applyTzOffset(
  utcMs: number | null,
  offsetMinutes: number | null,
): number | null {
  if (utcMs === null) return null;
  return offsetMinutes !== null ? utcMs - offsetMinutes * 60_000 : utcMs;
}

function to24Hour(hourRaw: number, ampm?: string): number | null {
  if (!ampm) return hourRaw >= 0 && hourRaw <= 23 ? hourRaw : null;
  if (hourRaw < 1 || hourRaw > 12) return null;
  const lower = ampm.toLowerCase();
  if (lower === "am") return hourRaw === 12 ? 0 : hourRaw;
  if (lower === "pm") return hourRaw === 12 ? 12 : hourRaw + 12;
  return null;
}

function parseForwardedDateCandidate(rawLine: string): number | null {
  const cleaned = rawLine
    .replace(/[\u00a0\u202f]/g, " ")
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/[ \t]+/g, " ")
    .trim()
    .slice(0, MAX_FORWARDED_DATE_CHARS);
  if (!cleaned) return null;

  // Never guess ambiguous numeric slash dates (MM/DD/YYYY vs DD/MM/YYYY).
  if (AMBIGUOUS_SLASH_DATE_RE.test(cleaned)) {
    return null;
  }

  // 1a. Strict ISO-8601 date or timestamp.
  const strictIso = parseStrictIso8601(cleaned);
  if (strictIso !== null) {
    return strictIso;
  }

  // 1b. Space-separated ISO (`YYYY-MM-DD HH:MM[:SS] [offset]`).
  const spaceIsoMatch = SPACE_ISO_RE.exec(cleaned);
  if (spaceIsoMatch) {
    const year = Number(spaceIsoMatch[1]);
    const month = Number(spaceIsoMatch[2]);
    const day = Number(spaceIsoMatch[3]);
    const hour = Number(spaceIsoMatch[4]);
    const minute = Number(spaceIsoMatch[5]);
    const second = spaceIsoMatch[6] ? Number(spaceIsoMatch[6]) : 0;
    const rawTz = spaceIsoMatch[7];
    if (rawTz) {
      const tzNorm =
        rawTz.toUpperCase() === "Z"
          ? "Z"
          : rawTz.includes(":")
            ? rawTz
            : `${rawTz.slice(0, 3)}:${rawTz.slice(3)}`;
      const isoStr = `${spaceIsoMatch[1]}-${spaceIsoMatch[2]}-${spaceIsoMatch[3]}T${String(hour).padStart(2, "0")}:${spaceIsoMatch[5]}:${String(second).padStart(2, "0")}${tzNorm}`;
      const ts = parseStrictIso8601(isoStr);
      if (ts !== null) return ts;
    } else {
      const ts = buildValidUtcMs(year, month, day, hour, minute, second);
      if (ts !== null) return ts;
    }
  }

  const { body: dateBody, offsetMinutes } = extractTrailingTimezone(cleaned);

  // 2. European numeric day-first (`DD.MM.YYYY`, `DD. MM. YYYY [v|ve] HH:MM [TZ]`).
  const euMatch = EU_NUMERIC_DATE_RE.exec(dateBody);
  if (euMatch) {
    const day = Number(euMatch[1]);
    const month = Number(euMatch[2]);
    const year = Number(euMatch[3]);
    const hasTime = euMatch[4] !== undefined;
    const hour = hasTime ? Number(euMatch[4]) : 0;
    const minute = euMatch[5] ? Number(euMatch[5]) : 0;
    const second = euMatch[6] ? Number(euMatch[6]) : 0;
    return applyTzOffset(
      buildValidUtcMs(year, month, day, hour, minute, second),
      hasTime ? offsetMinutes : null,
    );
  }

  // 3. Czech month name (`18. listopadu 2024 v 9:41 [SEČ|SELČ]`).
  const czMatch = CZECH_MONTH_DATE_RE.exec(dateBody);
  if (czMatch) {
    const day = Number(czMatch[1]);
    const month = CZECH_MONTHS[czMatch[2].toLowerCase()];
    const year = Number(czMatch[3]);
    if (month !== undefined) {
      const hasTime = czMatch[4] !== undefined;
      const hour = hasTime ? Number(czMatch[4]) : 0;
      const minute = czMatch[5] ? Number(czMatch[5]) : 0;
      const second = czMatch[6] ? Number(czMatch[6]) : 0;
      return applyTzOffset(
        buildValidUtcMs(year, month, day, hour, minute, second),
        hasTime ? offsetMinutes : null,
      );
    }
  }

  // 4a. English month-first (`On Monday, November 18th, 2024 at 09:41 AM [TZ]`).
  const enMf = EN_MONTH_FIRST_RE.exec(dateBody);
  if (enMf) {
    const month = EN_MONTHS[enMf[1].toLowerCase()];
    const day = Number(enMf[2]);
    const year = Number(enMf[3]);
    if (month !== undefined) {
      const hasTime = enMf[4] !== undefined;
      const hour = hasTime ? to24Hour(Number(enMf[4]), enMf[7]) : 0;
      const minute = enMf[5] ? Number(enMf[5]) : 0;
      const second = enMf[6] ? Number(enMf[6]) : 0;
      if (hour !== null) {
        return applyTzOffset(
          buildValidUtcMs(year, month, day, hour, minute, second),
          hasTime ? offsetMinutes : null,
        );
      }
    }
  }

  // 4b. English day-first (`18 Nov 2024 at 09:41 [CET]`, `18 November 2024, 9:41 PM [TZ]`).
  const enDf = EN_DAY_FIRST_RE.exec(dateBody);
  if (enDf) {
    const day = Number(enDf[1]);
    const month = EN_MONTHS[enDf[2].toLowerCase()];
    const year = Number(enDf[3]);
    if (month !== undefined) {
      const hasTime = enDf[4] !== undefined;
      const hour = hasTime ? to24Hour(Number(enDf[4]), enDf[7]) : 0;
      const minute = enDf[5] ? Number(enDf[5]) : 0;
      const second = enDf[6] ? Number(enDf[6]) : 0;
      if (hour !== null) {
        return applyTzOffset(
          buildValidUtcMs(year, month, day, hour, minute, second),
          hasTime ? offsetMinutes : null,
        );
      }
    }
  }

  // 5. RFC 2822 fallback (`Mon, 18 Nov 2024 09:41:00 +0100`).
  const rfcCandidate = cleaned.replace(/[ \t]*\([^()]*\)[ \t]*$/, "").trim();
  const rfcMatch =
    /^(?:[a-z]{3},[ \t]+)?(\d{1,2})[ \t]+([a-z]{3})[ \t]+(\d{4})[ \t]+(\d{1,2}):(\d{2})(?::(\d{2}))?[ \t]+(?:UTC|GMT|UT|Z|[+-]\d{4})$/i.exec(
      rfcCandidate,
    );
  if (rfcMatch) {
    const day = Number(rfcMatch[1]);
    const month = EN_MONTHS[rfcMatch[2].toLowerCase()];
    const year = Number(rfcMatch[3]);
    if (month !== undefined && buildValidUtcMs(year, month, day) !== null) {
      const ts = Date.parse(rfcCandidate);
      if (Number.isFinite(ts)) return ts;
    }
  }

  return null;
}

function findForwardedDateInText(
  content: string,
  referenceCreatedAtMs: number,
): string | null {
  const afterMarker = findForwardHeaderWindow(content);
  if (!afterMarker) return null;
  const dateMatch = DATE_LINE_RE.exec(afterMarker);
  if (!dateMatch) return null;

  const ts = parseForwardedDateCandidate(dateMatch[1]);
  if (ts === null) return null;

  const maxAllowed = referenceCreatedAtMs + LIMITS.FORWARDED_DATE_FUTURE_SKEW_MS;
  const minAllowed = Date.UTC(LIMITS.MIN_FORWARDED_DATE_YEAR, 0, 1);
  if (ts < minAllowed || ts > maxAllowed) {
    return null;
  }
  return new Date(ts).toISOString();
}

/**
 * Best-effort extraction of the original email date (`Date:`, `Sent:`, `Datum:`,
 * `Odesláno:`) inside a forwarded header block. Never throws and never rejects
 * ingest on unparseable or out-of-range dates.
 */
export function extractForwardedDate(
  text: string | null | undefined,
  html: string | null | undefined,
  referenceCreatedAtMs: number = Date.now(),
): string | null {
  if (text) {
    const fromText = findForwardedDateInText(
      text.slice(0, TEXT_SCAN_CHARS),
      referenceCreatedAtMs,
    );
    if (fromText !== null) return fromText;
  }
  if (html) {
    return findForwardedDateInText(stripHtmlPrefix(html), referenceCreatedAtMs);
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
    const ext = lastDot > 0 ? cleaned.slice(lastDot) : "";
    if (ext.length > 1 && ext.length <= MAX_EXTENSION_CHARS) {
      const stem = cleaned
        .slice(0, LIMITS.MAX_FILENAME_CHARS - ext.length)
        .replace(/[.\s]+$/, "");
      cleaned = stem.length > 0 ? stem + ext : fallback;
    } else {
      cleaned = cleaned
        .slice(0, LIMITS.MAX_FILENAME_CHARS)
        .replace(/[.\s]+$/, "");
    }
  }

  return cleaned.length > 0 ? cleaned : fallback;
}
