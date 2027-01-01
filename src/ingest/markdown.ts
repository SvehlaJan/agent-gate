import { LIMITS } from "../config";
import type { MarkdownStatus } from "../types";
import { stripLeakedHtmlHeaderPrefix } from "./forward";

const encoder = new TextEncoder();
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true });

const NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  lt: "<",
  gt: ">",
  amp: "&",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "—",
  ndash: "–",
  euro: "€",
  hellip: "…",
  bull: "•",
  copy: "©",
  reg: "®",
  trade: "™",
  laquo: "«",
  raquo: "»",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  times: "×",
  minus: "−",
  middot: "·",
  ensp: " ",
  emsp: " ",
  thinsp: " ",
  zwnj: "",
  zwj: "",
  shy: "",
  lrm: "",
  rlm: "",
  sbquo: "‚",
  bdquo: "„",
  lsaquo: "‹",
  rsaquo: "›",
  sect: "§",
  deg: "°",
  plusmn: "±",
  pound: "£",
  yen: "¥",
  cent: "¢",
  rarr: "→",
  larr: "←",
  uarr: "↑",
  darr: "↓",
  harr: "↔",
  frac12: "½",
  frac14: "¼",
  frac34: "¾",
  divide: "÷",
  sup2: "²",
  sup3: "³",
});

const ENTITY_RE = /&(?:([a-zA-Z]+)|#(\d+)|#x([0-9a-fA-F]+));/g;
const ZERO_WIDTH_RE = /[\u00ad\u034f\u200b-\u200f\ufeff]/g;
const RICH_HTML_RE = /<(?:table|h[1-6]|ul|ol)\b/i;
const HIDDEN_STYLE_RE = /(?:display\s*:\s*none|visibility\s*:\s*hidden)/i;
const TRACKING_PARAM_EXACT = new Set([
  "fbclid",
  "gclid",
  "dclid",
  "msclkid",
  "yclid",
  "twclid",
  "mc_cid",
  "mc_eid",
  "mkt_tok",
  "vero_id",
  "vero_conv",
  "hsctatracking",
  "_hsenc",
  "_hsmi",
  "oly_enc_id",
  "oly_anon_id",
  "rb_clickid",
  "s_cid",
  "igshid",
  "si",
  "srsltid",
  "wickedid",
  "epik",
  "spmailingid",
  "spuserid",
  "spjobid",
  "spreportid",
  // LinkedIn email click-tracking & one-time auth params
  "lipi",
  "midtoken",
  "midsig",
  "otptoken",
  "trk",
  "trkemail",
  "trackingid",
  "refid",
  "eid",
]);

const VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

const BLOCK_TAGS = new Set([
  "p",
  "div",
  "section",
  "article",
  "header",
  "footer",
  "main",
  "aside",
  "nav",
  "figure",
  "figcaption",
  "address",
  "form",
]);

const INLINE_TEXT_MIMES = new Set([
  "text/plain",
  "text/calendar",
  "text/csv",
  "application/json",
  "text/markdown",
]);

const INLINE_TEXT_EXTS = new Set([".ics", ".txt", ".csv", ".json", ".md"]);

const IMAGE_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".bmp",
  ".svg",
]);

const NON_PDF_DOC_MIMES = new Set([
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.oasis.opendocument.text",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.ms-excel.sheet.macroenabled.12",
  "application/vnd.ms-excel.sheet.binary.macroenabled.12",
  "application/vnd.ms-excel",
  "application/vnd.oasis.opendocument.spreadsheet",
  "application/vnd.apple.numbers",
  "application/xml",
  "text/xml",
  "text/html",
]);

const NON_PDF_DOC_EXTS = new Set([
  ".docx",
  ".odt",
  ".xlsx",
  ".xlsm",
  ".xlsb",
  ".xls",
  ".ods",
  ".numbers",
  ".xml",
  ".html",
  ".htm",
]);

const BLOCKED_EXEC_MIMES = new Set([
  "application/x-msdownload",
  "application/x-executable",
  "application/x-dosexec",
  "application/x-sh",
  "application/x-bat",
  "application/x-msi",
  "application/x-apple-diskimage",
]);

const BLOCKED_EXEC_EXTS = new Set([
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".sh",
  ".com",
  ".msi",
  ".app",
  ".dmg",
]);

const EXT_TO_MIME: Readonly<Record<string, string>> = Object.freeze({
  ".pdf": "application/pdf",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".odt": "application/vnd.oasis.opendocument.text",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".xlsm": "application/vnd.ms-excel.sheet.macroenabled.12",
  ".xlsb": "application/vnd.ms-excel.sheet.binary.macroenabled.12",
  ".xls": "application/vnd.ms-excel",
  ".ods": "application/vnd.oasis.opendocument.spreadsheet",
  ".numbers": "application/vnd.apple.numbers",
  ".csv": "text/csv",
  ".txt": "text/plain",
  ".md": "text/markdown",
  ".ics": "text/calendar",
  ".json": "application/json",
  ".xml": "application/xml",
  ".html": "text/html",
  ".htm": "text/html",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".bmp": "image/bmp",
  ".svg": "image/svg+xml",
});

export type ToMarkdownFn = (doc: {
  name: string;
  bytes: Uint8Array;
  contentType: string;
}) => Promise<{ ok: true; data: string } | { ok: false; error: string }>;

export function decodeHtmlEntitiesExpanded(input: string): string {
  return input
    .replace(ENTITY_RE, (match, name, dec, hex) => {
      if (name) {
        const val = NAMED_ENTITIES[String(name).toLowerCase()];
        return val !== undefined ? val : match;
      }
      if (dec || hex) {
        const cp = dec ? Number.parseInt(dec, 10) : Number.parseInt(hex, 16);
        if (Number.isInteger(cp) && cp >= 0x20 && cp <= 0x10ffff) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      return match;
    })
    .replace(ZERO_WIDTH_RE, "");
}

function getFileExtension(filename: string): string {
  const lower = filename.trim().toLowerCase();
  const dot = lower.lastIndexOf(".");
  return dot >= 0 ? lower.slice(dot) : "";
}

function parseAttributes(attrText: string): Record<string, string> {
  const attrs: Record<string, string> = Object.create(null);
  let i = 0;
  const len = attrText.length;
  while (i < len) {
    while (i < len && /\s/.test(attrText[i])) i++;
    if (i >= len || attrText[i] === "/") break;
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(attrText[i])) i++;
    const name = attrText.slice(nameStart, i).toLowerCase();
    while (i < len && /\s/.test(attrText[i])) i++;
    if (!name) {
      i++;
      continue;
    }
    if (attrText[i] !== "=") {
      attrs[name] = "";
      continue;
    }
    i++;
    while (i < len && /\s/.test(attrText[i])) i++;
    let value = "";
    if (i < len && (attrText[i] === '"' || attrText[i] === "'")) {
      const quote = attrText[i];
      i++;
      const valStart = i;
      while (i < len && attrText[i] !== quote) i++;
      value = attrText.slice(valStart, i);
      if (i < len) i++;
    } else {
      const valStart = i;
      while (i < len && !/[\s>]/.test(attrText[i])) i++;
      value = attrText.slice(valStart, i);
    }
    attrs[name] = decodeHtmlEntitiesExpanded(value);
  }
  return attrs;
}

function sanitizeAndCleanHref(rawHref: string): string | null {
  const trimmed = rawHref.trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("vbscript:") ||
    lower.startsWith("data:")
  ) {
    return null;
  }
  if (lower.startsWith("mailto:")) {
    return trimmed;
  }
  if (lower.startsWith("http://") || lower.startsWith("https://")) {
    try {
      const parsed = new URL(trimmed);
      const toDelete: string[] = [];
      for (const key of parsed.searchParams.keys()) {
        const lk = key.toLowerCase();
        if (lk.startsWith("utm_") || TRACKING_PARAM_EXACT.has(lk)) {
          toDelete.push(key);
        }
      }
      for (const key of toDelete) {
        parsed.searchParams.delete(key);
      }
      return parsed.toString();
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function formatLink(label: string, rawHref: string | null): string {
  const cleanLabel = label.replace(/\s+/g, " ").trim();
  if (!rawHref) return cleanLabel;
  const href = sanitizeAndCleanHref(rawHref);
  if (!href) return cleanLabel;
  if (href.toLowerCase().startsWith("mailto:")) {
    const addr = href.slice(7).split("?")[0].trim();
    if (!cleanLabel || cleanLabel.toLowerCase() === addr.toLowerCase() || cleanLabel.toLowerCase() === href.toLowerCase()) {
      return addr || cleanLabel;
    }
    return cleanLabel;
  }
  if (!cleanLabel) return "";
  if (cleanLabel === href || cleanLabel.replace(/\/$/, "") === href.replace(/\/$/, "")) {
    return href;
  }
  if (/^https?:\/\//i.test(cleanLabel)) {
    const cleanedLabel = sanitizeAndCleanHref(cleanLabel);
    if (cleanedLabel && cleanedLabel.replace(/\/$/, "") === href.replace(/\/$/, "")) {
      return href;
    }
  }
  return `[${cleanLabel}](${href})`;
}

interface TableFrame {
  hasNestedTable: boolean;
  rows: string[][];
  currentRow: string[] | null;
  cellStartOffset: number | null;
  buffer: string;
}

function isLeafUniformTable(frame: TableFrame): boolean {
  if (frame.hasNestedTable) return false;
  if (frame.rows.length < 2) return false;
  const cols = frame.rows[0].length;
  if (cols < 2 || cols > 12) return false;
  for (let r = 0; r < frame.rows.length; r++) {
    const row = frame.rows[r];
    if (row.length !== cols) return false;
    for (let c = 0; c < row.length; c++) {
      if (row[c].includes("\n")) return false;
    }
  }
  return true;
}

function renderGfmTable(rows: string[][]): string {
  const escapeCell = (s: string) => s.replace(/\|/g, "\\|").replace(/\s+/g, " ").trim();
  const header = `| ${rows[0].map(escapeCell).join(" | ")} |`;
  const sep = `| ${rows[0].map(() => "---").join(" | ")} |`;
  const body = rows.slice(1).map((r) => `| ${r.map(escapeCell).join(" | ")} |`);
  return `\n\n${[header, sep, ...body].join("\n")}\n\n`;
}

function renderFlattenedTable(rows: string[][]): string {
  const lines: string[] = [];
  for (let r = 0; r < rows.length; r++) {
    const joined = rows[r].map((c) => c.trim()).filter(Boolean).join("  ");
    if (joined) lines.push(joined);
  }
  return lines.length > 0 ? `\n${lines.join("\n")}\n` : "\n";
}

function isTrackingPixelImg(attrs: Record<string, string>): boolean {
  const src = (attrs.src ?? "").trim().toLowerCase();
  if (src.startsWith("cid:")) return true;
  const w = Number.parseInt((attrs.width ?? "").trim(), 10);
  const h = Number.parseInt((attrs.height ?? "").trim(), 10);
  if ((Number.isFinite(w) && w <= 2) || (Number.isFinite(h) && h <= 2)) {
    return true;
  }
  return false;
}

/**
 * Deterministic, linear, non-backtracking HTML-to-Markdown converter.
 */
export function htmlToMarkdown(rawHtml: string): string {
  if (!rawHtml) return "";
  const html = stripLeakedHtmlHeaderPrefix(rawHtml);

  let out = "";
  let inPre = false;
  let blockquoteDepth = 0;
  let skipRawTag: "script" | "style" | "head" | null = null;
  const hiddenSkipStack: string[] = [];
  const listStack: Array<{ ordered: boolean; count: number }> = [];
  const tableStack: TableFrame[] = [];
  const linkStack: Array<{ href: string | null; startOffset: number; targetIsTable: boolean }> = [];

  const getActiveBuf = (): string =>
    tableStack.length > 0 ? tableStack[tableStack.length - 1].buffer : out;

  const setActiveBuf = (next: string): void => {
    if (tableStack.length > 0) tableStack[tableStack.length - 1].buffer = next;
    else out = next;
  };

  const appendText = (chunk: string): void => {
    if (!chunk) return;
    if (skipRawTag !== null || hiddenSkipStack.length > 0) return;
    if (tableStack.length === 0 && blockquoteDepth > 0) {
      const prefix = "> ".repeat(blockquoteDepth);
      const parts = chunk.split("\n");
      let cur = getActiveBuf();
      for (let p = 0; p < parts.length; p++) {
        if (p > 0) cur += "\n";
        const seg = parts[p];
        if (seg.length > 0) {
          if (cur.length === 0 || cur.endsWith("\n")) cur += prefix;
          cur += seg;
        }
      }
      setActiveBuf(cur);
      return;
    }
    setActiveBuf(getActiveBuf() + chunk);
  };

  const appendHtmlText = (rawChunk: string): void => {
    if (!rawChunk) return;
    if (skipRawTag !== null || hiddenSkipStack.length > 0) return;
    if (inPre) {
      appendText(decodeHtmlEntitiesExpanded(rawChunk));
      return;
    }
    let text = decodeHtmlEntitiesExpanded(rawChunk).replace(/\s+/g, " ");
    const cur = getActiveBuf();
    if (
      (cur.length === 0 || cur.endsWith("\n") || cur.endsWith(" ")) &&
      text.startsWith(" ")
    ) {
      text = text.slice(1);
    }
    if (text.length === 0) return;
    appendText(text);
  };

  const appendNewline = (count: number): void => {
    if (skipRawTag !== null || hiddenSkipStack.length > 0) return;
    let cur = getActiveBuf();
    const existing = cur.match(/\n*$/)?.[0].length ?? 0;
    const needed = Math.max(0, count - existing);
    if (needed > 0) {
      cur += "\n".repeat(needed);
      setActiveBuf(cur);
    }
  };

  const finalizeCellIfOpen = (frame: TableFrame): void => {
    if (frame.cellStartOffset !== null && frame.currentRow !== null) {
      const cellText = frame.buffer
        .slice(frame.cellStartOffset)
        .replace(/[ \t]+/g, " ")
        .replace(/\n+/g, "\n")
        .trim();
      frame.currentRow.push(cellText);
      frame.buffer = frame.buffer.slice(0, frame.cellStartOffset);
      frame.cellStartOffset = null;
    }
  };

  const closeTopTable = (): void => {
    if (tableStack.length === 0) return;
    const frame = tableStack.pop()!;
    finalizeCellIfOpen(frame);
    if (frame.currentRow && frame.currentRow.length > 0) {
      frame.rows.push(frame.currentRow);
    }
    const rendered = isLeafUniformTable(frame)
      ? renderGfmTable(frame.rows)
      : renderFlattenedTable(frame.rows);
    const combined = frame.buffer.trim()
      ? `${rendered.trim()}\n\n${frame.buffer.trim()}\n`
      : rendered;
    if (tableStack.length > 0) {
      const parent = tableStack[tableStack.length - 1];
      if (!parent.currentRow) parent.currentRow = [];
      parent.currentRow.push(combined.trim());
    } else {
      appendText(combined);
    }
  };

  let i = 0;
  const len = html.length;
  while (i < len) {
    const lt = html.indexOf("<", i);
    if (lt === -1) {
      appendHtmlText(html.slice(i));
      break;
    }

    if (lt > i) {
      appendHtmlText(html.slice(i, lt));
    }

    // HTML / MSO comments
    if (html.startsWith("<!--", lt)) {
      const endComment = html.indexOf("-->", lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }

    // Find tag closing '>', respecting quoted attribute strings.
    let gt = lt + 1;
    let quote: string | null = null;
    while (gt < len) {
      const ch = html[gt];
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      gt++;
    }
    if (gt >= len) break;

    const rawTagInner = html.slice(lt + 1, gt);
    i = gt + 1;

    // Ignore declarations like <!doctype html> or <?xml ...?>
    if (rawTagInner.startsWith("!") || rawTagInner.startsWith("?")) {
      continue;
    }

    const trimmedInner = rawTagInner.trim();
    if (!trimmedInner) continue;
    const isClosing = trimmedInner.startsWith("/");
    const bodyInner = isClosing ? trimmedInner.slice(1).trim() : trimmedInner;
    const nameMatch = /^([a-zA-Z0-9]+)/.exec(bodyInner);
    if (!nameMatch) continue;
    const tag = nameMatch[1].toLowerCase();
    const rest = bodyInner.slice(nameMatch[1].length);
    const selfClosing = !isClosing && /\/\s*$/.test(rest);

    // Handle raw-text skipped blocks (<script>, <style>, <head>)
    if (skipRawTag !== null) {
      if (isClosing && tag === skipRawTag) {
        skipRawTag = null;
      }
      continue;
    }
    if (!isClosing && (tag === "script" || tag === "style" || tag === "head") && !selfClosing) {
      skipRawTag = tag;
      continue;
    }

    // Handle hidden element subtrees
    if (hiddenSkipStack.length > 0) {
      if (isClosing) {
        const matchIdx = hiddenSkipStack.lastIndexOf(tag);
        if (matchIdx !== -1) {
          hiddenSkipStack.length = matchIdx;
        }
      } else if (!VOID_TAGS.has(tag) && !selfClosing) {
        hiddenSkipStack.push(tag);
      }
      continue;
    }

    const attrs = isClosing ? {} : parseAttributes(rest);
    if (!isClosing) {
      const isHidden =
        "hidden" in attrs ||
        (attrs.style !== undefined && HIDDEN_STYLE_RE.test(attrs.style));
      if (isHidden) {
        if (!VOID_TAGS.has(tag) && !selfClosing) {
          hiddenSkipStack.push(tag);
        }
        continue;
      }
    }

    if (tag === "br") {
      appendText("\n");
      continue;
    }
    if (tag === "hr") {
      appendNewline(2);
      appendText("---");
      appendNewline(2);
      continue;
    }
    if (tag === "img") {
      if (!isTrackingPixelImg(attrs)) {
        const alt = (attrs.alt ?? "").trim();
        if (alt) appendText(alt);
      }
      continue;
    }

    if (tag === "table") {
      if (!isClosing) {
        if (tableStack.length > 0) {
          const parent = tableStack[tableStack.length - 1];
          parent.hasNestedTable = true;
          finalizeCellIfOpen(parent);
        }
        tableStack.push({
          hasNestedTable: false,
          rows: [],
          currentRow: null,
          cellStartOffset: null,
          buffer: "",
        });
      } else {
        closeTopTable();
      }
      continue;
    }

    if (tableStack.length > 0) {
      const frame = tableStack[tableStack.length - 1];
      if (tag === "tr") {
        finalizeCellIfOpen(frame);
        if (isClosing) {
          if (frame.currentRow && frame.currentRow.length > 0) {
            frame.rows.push(frame.currentRow);
          }
          frame.currentRow = null;
        } else {
          if (frame.currentRow && frame.currentRow.length > 0) {
            frame.rows.push(frame.currentRow);
          }
          frame.currentRow = [];
        }
        continue;
      }
      if (tag === "td" || tag === "th") {
        finalizeCellIfOpen(frame);
        if (!isClosing) {
          if (!frame.currentRow) frame.currentRow = [];
          frame.cellStartOffset = frame.buffer.length;
        }
        continue;
      }
    }

    if (tag === "a") {
      if (!isClosing) {
        const buf = getActiveBuf();
        linkStack.push({
          href: attrs.href ?? null,
          startOffset: buf.length,
          targetIsTable: tableStack.length > 0,
        });
      } else if (linkStack.length > 0) {
        const lk = linkStack.pop()!;
        if (lk.targetIsTable === (tableStack.length > 0)) {
          const buf = getActiveBuf();
          if (lk.startOffset <= buf.length) {
            const rawLabel = buf.slice(lk.startOffset);
            if (
              tableStack.length === 0 &&
              blockquoteDepth > 0 &&
              (lk.startOffset === 0 || buf[lk.startOffset - 1] === "\n")
            ) {
              const bqPrefix = "> ".repeat(blockquoteDepth);
              if (rawLabel.startsWith(bqPrefix)) {
                const cleanRawLabel = rawLabel
                  .slice(bqPrefix.length)
                  .replace(/\n(?:> )+/g, " ");
                const replaced = formatLink(cleanRawLabel, lk.href);
                setActiveBuf(
                  buf.slice(0, lk.startOffset) +
                    (replaced.length > 0 ? bqPrefix + replaced : ""),
                );
                continue;
              }
            }
            const replaced = formatLink(rawLabel, lk.href);
            setActiveBuf(buf.slice(0, lk.startOffset) + replaced);
          }
        }
      }
      continue;
    }

    if (/^h[1-6]$/.test(tag)) {
      const level = Number(tag[1]);
      if (!isClosing) {
        appendNewline(2);
        appendText("#".repeat(level) + " ");
      } else {
        appendNewline(2);
      }
      continue;
    }

    if (tag === "strong" || tag === "b") {
      appendText("**");
      continue;
    }
    if (tag === "em" || tag === "i") {
      appendText("*");
      continue;
    }
    if (tag === "pre") {
      if (!isClosing) {
        inPre = true;
        appendNewline(2);
        appendText("```\n");
      } else {
        inPre = false;
        appendNewline(1);
        appendText("```");
        appendNewline(2);
      }
      continue;
    }
    if (tag === "code") {
      if (!inPre) appendText("`");
      continue;
    }
    if (tag === "blockquote") {
      if (!isClosing) {
        blockquoteDepth++;
        appendNewline(1);
      } else {
        blockquoteDepth = Math.max(0, blockquoteDepth - 1);
        appendNewline(2);
      }
      continue;
    }
    if (tag === "ul" || tag === "ol") {
      if (!isClosing) {
        listStack.push({ ordered: tag === "ol", count: 0 });
        appendNewline(listStack.length === 1 ? 2 : 1);
      } else if (listStack.length > 0) {
        listStack.pop();
        appendNewline(listStack.length === 0 ? 2 : 1);
      }
      continue;
    }
    if (tag === "li") {
      if (!isClosing) {
        appendNewline(1);
        const top = listStack[listStack.length - 1];
        const indent = listStack.length > 1 ? "  ".repeat(listStack.length - 1) : "";
        if (top && top.ordered) {
          top.count++;
          appendText(`${indent}${top.count}. `);
        } else {
          appendText(`${indent}- `);
        }
      } else {
        appendNewline(1);
      }
      continue;
    }

    if (BLOCK_TAGS.has(tag)) {
      appendNewline(tag === "p" ? 2 : 1);
    }
  }

  while (tableStack.length > 0) {
    closeTopTable();
  }

  return out
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/**
 * True only for structural HTML elements (tables, headings, lists).
 * Deliberately excludes `<a href>` so linkified `mailto:` headers in plain-text
 * forwards do not trigger HTML conversion.
 */
export function hasRichHtmlStructure(html: string): boolean {
  return RICH_HTML_RE.test(html);
}

function normalizePlainText(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const norm = raw
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return norm.length > 0 ? norm : null;
}

const FORWARD_MARKER_SCAN_CHARS = 2048;
const MAX_FORWARD_HEADER_LINES = 20;
const FULL_LINE_FORWARD_MARKER_RE =
  /^[-_=*\s]*(?:begin\s+forwarded\s+message|forwarded\s+message|original\s+message|anfang\s+der\s+weitergeleiteten\s+nachricht|weitergeleitete\s+nachricht|ursprüngliche\s+nachricht|début\s+du\s+message\s+réexpédié|message\s+transféré|message\s+d'origine|inicio\s+del\s+mensaje\s+reenviado|mensaje\s+reenviado|mensaje\s+original|inizio\s+messaggio\s+inoltrato|messaggio\s+inoltrato|messaggio\s+originale|begin\s+doorgestuurd\s+bericht|doorgestuurd\s+bericht|oorspronkelijk\s+bericht|początek\s+przekazywanej\s+wiadomości|przekazywana\s+wiadomość|wiadomość\s+przekazana|wiadomość\s+oryginalna|začátek\s+přepos[ií]?lané\s+zprávy|přeposlaná\s+zpráva|původní\s+zpráva|preposlaná\s+správa|pôvodná\s+správa)[-_=*:\s]*$/i;
const FORWARD_HEADER_KEY_RE =
  /^(?:from|von|de|da|van|od|odesílatel|date|sent|datum|gesendet|envoyé|fecha|enviado|data|inviato|verzonden|wysłano|odesláno|odoslané|subject|betreff|objet|asunto|oggetto|onderwerp|temat|předmět|predmet|to|an|à|para|a|aan|do|komu|pro|příjemce|cc|kopie|dw|bcc|cco|udw|skrytá\s+kopie|reply-to|antwort\s+an|répondre\s+à|responder\s+a|rispondi\s+a|antwoord\s+aan|odpowiedz\s+do|odpovědět)\s*:/i;

function stripLeadingQuotes(line: string): { depth: number; rest: string } {
  let pos = 0;
  let depth = 0;
  const len = line.length;
  while (pos < len) {
    let tmp = pos;
    while (tmp < len && (line[tmp] === " " || line[tmp] === "\t")) tmp++;
    if (line[tmp] === ">") {
      depth++;
      pos = tmp + 1;
      if (pos < len && line[pos] === " ") pos++;
    } else {
      break;
    }
  }
  return { depth, rest: line.slice(pos) };
}

function stripUpToNQuotes(line: string, count: number): string {
  let pos = 0;
  let stripped = 0;
  const len = line.length;
  while (pos < len && stripped < count) {
    let tmp = pos;
    while (tmp < len && (line[tmp] === " " || line[tmp] === "\t")) tmp++;
    if (line[tmp] === ">") {
      stripped++;
      pos = tmp + 1;
      if (pos < len && line[pos] === " ") pos++;
    } else {
      break;
    }
  }
  return line.slice(pos);
}

function isForwardHeaderLine(line: string): boolean {
  const rest = stripLeadingQuotes(line).rest.trim();
  const cleaned = rest.replace(/^[*_\s]+/, "").replace(/[*_\s]+(?=:)/, "");
  return FORWARD_HEADER_KEY_RE.test(cleaned);
}

function classifyHeaderTableRow(line: string): "sep" | "header" | "other" {
  const rest = stripLeadingQuotes(line).rest.trim();
  if (!rest.startsWith("|") || !rest.endsWith("|")) return "other";
  const cells = rest.slice(1, -1).split("|");
  if (cells.length !== 2) return "other";
  if (
    /^\s*:?-{3,}:?\s*$/.test(cells[0]) &&
    /^\s*:?-{3,}:?\s*$/.test(cells[1])
  ) {
    return "sep";
  }
  const key = cells[0].trim().replace(/^[*_\s]+/, "").replace(/[*_\s]+$/, "");
  if (FORWARD_HEADER_KEY_RE.test(key)) return "header";
  return "other";
}

function trimBlankQuoteLines(lines: string[]): string[] {
  let start = 0;
  let end = lines.length;
  while (start < end && stripLeadingQuotes(lines[start]).rest.trim() === "") {
    start++;
  }
  while (end > start && stripLeadingQuotes(lines[end - 1]).rest.trim() === "") {
    end--;
  }
  return lines.slice(start, end);
}

function normalizeSectionLines(lines: string[]): string {
  return lines
    .map((line) => line.replace(/[ \t]+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .replace(/^\n+|\n+$/g, "");
}

/**
 * Strips the outermost inline forwarding header block (multilingual US/EU
 * markers & headers, including Thunderbird's 2-column header table) and
 * unwraps uniform forward quoting and leading indentation while preserving any
 * owner note above it.
 */
export function stripForwardWrapper(md: string): string {
  if (!md) return "";
  const lines = md.replace(/\r\n?/g, "\n").split("\n");
  let charsSeen = 0;

  for (let i = 0; i < lines.length && charsSeen <= FORWARD_MARKER_SCAN_CHARS; i++) {
    charsSeen += lines[i].length + 1;
    const candidate = stripLeadingQuotes(lines[i])
      .rest.trim()
      .replace(/^[*_]+|[*_]+$/g, "")
      .trim();
    if (!candidate || !FULL_LINE_FORWARD_MARKER_RE.test(candidate)) continue;

    const limit = Math.min(lines.length, i + 1 + MAX_FORWARD_HEADER_LINES);
    let j = i + 1;
    while (j < limit && stripLeadingQuotes(lines[j]).rest.trim() === "") {
      j++;
    }

    let headerCount = 0;
    let lastHeaderIdx = i;

    if (j < limit && classifyHeaderTableRow(lines[j]) === "header") {
      while (j < limit) {
        const cls = classifyHeaderTableRow(lines[j]);
        if (cls === "header") {
          headerCount++;
          lastHeaderIdx = j;
          j++;
        } else if (cls === "sep") {
          lastHeaderIdx = j;
          j++;
        } else {
          break;
        }
      }
    } else {
      let prevWasHeader = false;
      let prevUnquoted = "";
      while (j < limit) {
        const unquoted = stripLeadingQuotes(lines[j]).rest;
        if (isForwardHeaderLine(lines[j])) {
          headerCount++;
          lastHeaderIdx = j;
          prevWasHeader = true;
          prevUnquoted = unquoted;
          j++;
        } else if (
          prevWasHeader &&
          /^[ \t]+\S/.test(unquoted) &&
          /[,;]\s*$/.test(prevUnquoted)
        ) {
          lastHeaderIdx = j;
          prevUnquoted = unquoted;
          j++;
        } else if (
          headerCount > 0 &&
          unquoted.trim() === "" &&
          j + 1 < limit &&
          isForwardHeaderLine(lines[j + 1])
        ) {
          prevWasHeader = false;
          j++;
        } else {
          break;
        }
      }
    }

    if (headerCount < 1) continue;

    const prefixLines = trimBlankQuoteLines(lines.slice(0, i));
    let bodyLines = trimBlankQuoteLines(lines.slice(lastHeaderIdx + 1));

    let minQuoteDepth = Number.POSITIVE_INFINITY;
    for (let k = 0; k < bodyLines.length; k++) {
      const q = stripLeadingQuotes(bodyLines[k]);
      if (q.rest.trim().length > 0 && q.depth < minQuoteDepth) {
        minQuoteDepth = q.depth;
      }
    }
    if (Number.isFinite(minQuoteDepth) && minQuoteDepth > 0) {
      bodyLines = bodyLines.map((line) => stripUpToNQuotes(line, minQuoteDepth));
    }

    let allStartSpace = true;
    let allStartTab = true;
    let hasNonEmpty = false;
    let minSpaces = Number.POSITIVE_INFINITY;
    let minTabs = Number.POSITIVE_INFINITY;

    for (let k = 0; k < bodyLines.length; k++) {
      const line = bodyLines[k];
      if (line.trim().length === 0) continue;
      hasNonEmpty = true;
      if (line.startsWith(" ")) {
        let s = 0;
        while (s < line.length && line[s] === " ") s++;
        if (s < minSpaces) minSpaces = s;
        allStartTab = false;
      } else if (line.startsWith("\t")) {
        let t = 0;
        while (t < line.length && line[t] === "\t") t++;
        if (t < minTabs) minTabs = t;
        allStartSpace = false;
      } else {
        allStartSpace = false;
        allStartTab = false;
        break;
      }
    }

    if (hasNonEmpty && allStartSpace && Number.isFinite(minSpaces) && minSpaces > 0) {
      bodyLines = bodyLines.map((line) =>
        line.trim().length === 0 ? "" : line.slice(minSpaces),
      );
    } else if (hasNonEmpty && allStartTab && Number.isFinite(minTabs) && minTabs > 0) {
      bodyLines = bodyLines.map((line) =>
        line.trim().length === 0 ? "" : line.slice(minTabs),
      );
    }

    const prefix = normalizeSectionLines(prefixLines).trim();
    const body = normalizeSectionLines(bodyLines);
    if (prefix && body) return `${prefix}\n\n${body}`;
    return prefix || body;
  }

  return md;
}

export function selectEmailBodyMarkdown(
  text: string | null | undefined,
  html: string | null | undefined,
): string | null {
  const normText = normalizePlainText(text);
  const hasHtml = typeof html === "string" && html.trim().length > 0;

  let chosen: string | null = normText;
  if (
    hasHtml &&
    (!normText || normText.length < 200 || hasRichHtmlStructure(html!))
  ) {
    const md = htmlToMarkdown(html!);
    if (md.length > 0) chosen = md;
  }
  if (chosen === null) return null;
  return stripForwardWrapper(chosen);
}

/**
 * Wraps Cloudflare Workers AI `env.AI.toMarkdown()`, explicitly disabling
 * embedded image vision conversion so images inside PDFs/DOCX/HTML never hit
 * global vision AI models.
 */
export function createWorkersAiToMarkdown(ai: Ai): ToMarkdownFn {
  return async (doc) => {
    try {
      const exactBuf = doc.bytes.slice().buffer as ArrayBuffer;
      const res = await ai.toMarkdown(
        {
          name: doc.name,
          blob: new Blob([exactBuf], { type: doc.contentType }),
        },
        {
          conversionOptions: {
            pdf: { images: { convert: false }, metadata: false },
            docx: { images: { convert: false } },
            html: { images: { convert: false, convertOGImage: false } },
          },
        },
      );
      if (res.format === "error") {
        return { ok: false, error: res.error || "conversion_error" };
      }
      if (typeof res.data !== "string") {
        return { ok: false, error: "empty_response" };
      }
      return { ok: true, data: res.data };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "ai_throw",
      };
    }
  };
}

export async function convertBinaryToMarkdown(params: {
  filename: string;
  contentType: string;
  bytes: Uint8Array;
  toMarkdownFn?: ToMarkdownFn;
  deadlineMs: number;
}): Promise<{
  markdown: string | null;
  status: MarkdownStatus;
  aiMs: number;
  errorCode?: string;
}> {
  const mime = params.contentType.split(";")[0].trim().toLowerCase();
  const ext = getFileExtension(params.filename);

  // 1. Direct UTF-8 text (zero AI call)
  if (INLINE_TEXT_MIMES.has(mime) || INLINE_TEXT_EXTS.has(ext)) {
    try {
      const text = fatalUtf8Decoder.decode(params.bytes);
      return { markdown: text, status: "inline_text", aiMs: 0 };
    } catch {
      return { markdown: null, status: "unsupported", aiMs: 0 };
    }
  }

  // 2. Skip all images (zero vision AI Neuron cost, zero non-EU image upload)
  if (mime.startsWith("image/") || IMAGE_EXTS.has(ext)) {
    return { markdown: null, status: "image_raw_only", aiMs: 0 };
  }

  // 3. Born-digital PDF
  const isPdf = mime === "application/pdf" || ext === ".pdf";
  const isNonPdfDoc = NON_PDF_DOC_MIMES.has(mime) || NON_PDF_DOC_EXTS.has(ext);
  if (!isPdf && !isNonPdfDoc) {
    return { markdown: null, status: "unsupported", aiMs: 0 };
  }

  const maxBytes = isPdf
    ? LIMITS.MAX_DOCUMENT_TO_MARKDOWN_BYTES
    : LIMITS.MAX_NON_PDF_TO_MARKDOWN_BYTES;
  if (params.bytes.byteLength > maxBytes) {
    return { markdown: null, status: "too_large", aiMs: 0 };
  }

  const remainingMs = params.deadlineMs - Date.now();
  if (remainingMs <= 0) {
    return { markdown: null, status: "skipped_budget", aiMs: 0 };
  }
  if (!params.toMarkdownFn) {
    return {
      markdown: null,
      status: "failed",
      aiMs: 0,
      errorCode: "ai_unavailable",
    };
  }

  const timeoutMs = Math.min(LIMITS.TO_MARKDOWN_ITEM_TIMEOUT_MS, remainingMs);
  const start = Date.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const res = await Promise.race([
      params.toMarkdownFn({
        name: params.filename,
        bytes: params.bytes,
        contentType: isPdf ? "application/pdf" : mime || "application/octet-stream",
      }),
      new Promise<{ ok: false; error: string }>((resolve) => {
        timer = setTimeout(() => resolve({ ok: false, error: "timeout" }), timeoutMs);
      }),
    ]);
    const aiMs = Date.now() - start;
    if (!res.ok) {
      return {
        markdown: null,
        status: "failed",
        aiMs,
        errorCode: res.error === "timeout" ? "ai_timeout" : "ai_error",
      };
    }
    if (
      isPdf &&
      params.bytes.byteLength > LIMITS.SCANNED_PDF_MIN_BYTES &&
      res.data.trim().length < LIMITS.SCANNED_PDF_MIN_TEXT_CHARS
    ) {
      return { markdown: null, status: "no_text_layer", aiMs };
    }
    return { markdown: res.data, status: "ok", aiMs };
  } catch {
    return {
      markdown: null,
      status: "failed",
      aiMs: Date.now() - start,
      errorCode: "ai_error",
    };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Truncates Markdown on UTF-16 code-point boundaries so both raw UTF-8 length
 * and JSON-serialized byte length fit inside their respective budgets.
 */
export function truncateMarkdownToJsonBudget(
  rawMarkdown: string,
  maxRawUtf8Bytes: number,
  maxJsonEncodedBytes: number,
  suffix = "\n\n[TRUNCATED — request raw file if full content needed]",
): { text: string; truncated: boolean; jsonBytes: number } {
  if (maxJsonEncodedBytes <= 2) {
    return { text: "", truncated: rawMarkdown.length > 0, jsonBytes: 2 };
  }
  const fullRawBytes = encoder.encode(rawMarkdown).byteLength;
  const fullJsonBytes = encoder.encode(JSON.stringify(rawMarkdown)).byteLength;
  if (fullRawBytes <= maxRawUtf8Bytes && fullJsonBytes <= maxJsonEncodedBytes) {
    return { text: rawMarkdown, truncated: false, jsonBytes: fullJsonBytes };
  }

  const fits = (prefixLen: number, useSuffix: boolean): boolean => {
    const candidate = rawMarkdown.slice(0, prefixLen) + (useSuffix ? suffix : "");
    return (
      encoder.encode(candidate).byteLength <= maxRawUtf8Bytes &&
      encoder.encode(JSON.stringify(candidate)).byteLength <= maxJsonEncodedBytes
    );
  };

  const suffixFits = fits(0, true);
  let lo = 0;
  let hi = rawMarkdown.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid, suffixFits)) lo = mid;
    else hi = mid - 1;
  }

  // Avoid splitting a UTF-16 surrogate pair.
  if (lo > 0 && lo < rawMarkdown.length) {
    const prev = rawMarkdown.charCodeAt(lo - 1);
    if (prev >= 0xd800 && prev <= 0xdbff) {
      lo--;
    }
  }

  const text = rawMarkdown.slice(0, lo) + (suffixFits ? suffix : "");
  return {
    text,
    truncated: true,
    jsonBytes: encoder.encode(JSON.stringify(text)).byteLength,
  };
}

/**
 * Resolves and validates standalone document MIME types, rejecting executables
 * and falling back to filename extension when the browser sends an empty type.
 */
export function resolveDocumentContentType(
  rawContentType: string | undefined,
  filename: string,
): { ok: true; contentType: string } | { ok: false; message: string } {
  const ext = getFileExtension(filename);
  const mediaType = (rawContentType ?? "").split(";")[0].trim().toLowerCase();

  if (BLOCKED_EXEC_EXTS.has(ext) || BLOCKED_EXEC_MIMES.has(mediaType)) {
    return { ok: false, message: "Executable file types are not allowed" };
  }

  if (mediaType && mediaType !== "application/octet-stream") {
    const isAllowed =
      mediaType === "application/pdf" ||
      mediaType.startsWith("image/") ||
      INLINE_TEXT_MIMES.has(mediaType) ||
      NON_PDF_DOC_MIMES.has(mediaType);
    if (!isAllowed) {
      return { ok: false, message: "Unsupported document Content-Type" };
    }
    return { ok: true, contentType: mediaType };
  }

  const inferred = EXT_TO_MIME[ext];
  if (!inferred) {
    return { ok: false, message: "Unsupported document file extension" };
  }
  return { ok: true, contentType: inferred };
}
