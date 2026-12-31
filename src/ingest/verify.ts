import { addressParser } from "postal-mime";
import { LIMITS } from "../config";
import { sanitizeHeaderNames } from "../log";
import { routeRecipient } from "./route";

export type ReadHeaderBlockErrorCode =
  | "leading_blank_line"
  | "missing_header_terminator"
  | "header_block_too_large";

export type ReadHeaderBlockResult =
  | {
      ok: true;
      headerBytes: Uint8Array;
      remainderPrefix: Uint8Array;
      rawPrefix: Uint8Array;
      reader: ReadableStreamDefaultReader<Uint8Array>;
    }
  | { ok: false; errorCode: ReadHeaderBlockErrorCode };

export type VerifyErrorCode =
  | "invalid_header_syntax"
  | "missing_ar"
  | "missing_arc"
  | "non_trace_before_ar"
  | "non_trace_before_arc"
  | "invalid_ar_syntax"
  | "invalid_arc_syntax"
  | "invalid_arc_instance"
  | "untrusted_authserv_id"
  | "dmarc_missing"
  | "dmarc_multiple"
  | "dmarc_not_pass"
  | "dmarc_domain_mismatch"
  | "auto_forward_inbox_only"
  | "auto_forward_envelope_mismatch"
  | "spf_missing"
  | "spf_multiple"
  | "spf_not_pass"
  | "spf_mailfrom_mismatch"
  | "forwarded_from_mismatch"
  | "missing_from"
  | "duplicate_from"
  | "invalid_from"
  | "sender_not_allowed"
  | "missing_to"
  | "duplicate_to"
  | "invalid_to"
  | "to_mismatch"
  | "missing_message_id"
  | "duplicate_message_id"
  | "invalid_message_id";

export type VerifyHeadersResult =
  | {
      ok: true;
      mode: "direct" | "proton_auto_forward";
      from: string;
      to: string;
      messageId: string;
      forwardedBy?: string;
    }
  | { ok: false; errorCode: VerifyErrorCode; headerNames?: string[] };

interface HeaderField {
  name: string;
  value: string;
}

type AuthToken =
  | { kind: "word"; value: string; quoted: boolean }
  | { kind: "eq" };

const CR = 0x0d;
const LF = 0x0a;

const AUTHSERV_ID = "mx.cloudflare.net";
const PROTON_FORWARD_DOMAIN = "forward.protonmail.ch";

/**
 * Only RFC 5322 trace headers plus Cloudflare's ARC/SPF trace fields may precede
 * the first Authentication-Results or ARC-Authentication-Results header
 * (docs/ARCHITECTURE.md §4 step 2, spikes/email-auth/README.md).
 */
const TRACE_HEADERS = new Set([
  "received",
  "arc-seal",
  "arc-message-signature",
  "arc-authentication-results",
  "received-spf",
]);

// RFC 5322 field-name: 1*ftext (printable US-ASCII except ':'), rejecting obsolete WSP before ':'.
const HEADER_NAME_RE = /^[!-9;-~]+$/;
const POSITIVE_INT_RE = /^[1-9]\d*$/;
const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+$/;

const enum LineState {
  LineStart = 0,
  BlankCR = 1,
  LineContent = 2,
  AfterCR = 3,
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

/**
 * Incrementally reads up to the first blank line (`\r\n\r\n`, `\n\n`, `\r\n\n`, `\n\r\n`)
 * without buffering the remaining email body. Leaves `reader` open on success so the
 * caller can continue reading after auth and size checks pass; cancels it on any failure.
 */
export async function readHeaderBlock(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number = LIMITS.HEADER_BYTES,
): Promise<ReadHeaderBlockResult> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let state = LineState.LineStart;
  let lineStartPos = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      await cancelReader(reader);
      return { ok: false, errorCode: "missing_header_terminator" };
    }
    if (value.byteLength === 0) continue;

    const chunkOffset = totalBytes;
    chunks.push(value);
    totalBytes += value.byteLength;

    for (let i = 0; i < value.byteLength; i++) {
      const b = value[i];
      const absPos = chunkOffset + i;

      if (absPos >= maxBytes) {
        await cancelReader(reader);
        return { ok: false, errorCode: "header_block_too_large" };
      }

      switch (state) {
        case LineState.LineStart:
          if (b === LF) {
            if (lineStartPos === 0) {
              await cancelReader(reader);
              return { ok: false, errorCode: "leading_blank_line" };
            }
            const rawPrefix = concatBytes(chunks, totalBytes);
            return {
              ok: true,
              headerBytes: rawPrefix.subarray(0, lineStartPos),
              remainderPrefix: rawPrefix.subarray(absPos + 1),
              rawPrefix,
              reader,
            };
          }
          state = b === CR ? LineState.BlankCR : LineState.LineContent;
          break;

        case LineState.BlankCR:
          if (b === LF) {
            if (lineStartPos === 0) {
              await cancelReader(reader);
              return { ok: false, errorCode: "leading_blank_line" };
            }
            const rawPrefix = concatBytes(chunks, totalBytes);
            return {
              ok: true,
              headerBytes: rawPrefix.subarray(0, lineStartPos),
              remainderPrefix: rawPrefix.subarray(absPos + 1),
              rawPrefix,
              reader,
            };
          }
          state = b === CR ? LineState.AfterCR : LineState.LineContent;
          break;

        case LineState.LineContent:
          if (b === LF) {
            state = LineState.LineStart;
            lineStartPos = absPos + 1;
          } else if (b === CR) {
            state = LineState.AfterCR;
          }
          break;

        case LineState.AfterCR:
          if (b === LF) {
            state = LineState.LineStart;
            lineStartPos = absPos + 1;
          } else {
            state = b === CR ? LineState.AfterCR : LineState.LineContent;
          }
          break;
      }
    }

    if (totalBytes >= maxBytes) {
      await cancelReader(reader);
      return { ok: false, errorCode: "header_block_too_large" };
    }
  }
}

/**
 * Splits and unfolds raw header bytes in strict document order.
 * Rejects NUL bytes, stray CR bytes, empty internal lines, leading continuation lines,
 * and non-ftext header names (including obsolete whitespace before ':').
 */
function parseAndUnfoldHeaders(headerBytes: Uint8Array): HeaderField[] | null {
  const text = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(
    headerBytes,
  );
  if (text.includes("\0")) return null;

  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === CR) {
      if (i + 1 >= text.length || text.charCodeAt(i + 1) !== LF) {
        return null;
      }
      lines.push(text.slice(start, i));
      i++;
      start = i + 1;
    } else if (ch === LF) {
      lines.push(text.slice(start, i));
      start = i + 1;
    }
  }
  if (start < text.length) {
    lines.push(text.slice(start));
  }

  const fields: HeaderField[] = [];
  for (const line of lines) {
    if (line.length === 0) return null;
    const first = line[0];
    if (first === " " || first === "\t") {
      if (fields.length === 0) return null;
      fields[fields.length - 1].value += line;
      continue;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) return null;
    const rawName = line.slice(0, colonIdx);
    if (!HEADER_NAME_RE.test(rawName)) return null;
    fields.push({
      name: rawName.toLowerCase(),
      value: line.slice(colonIdx + 1),
    });
  }

  return fields.length > 0 ? fields : null;
}

/**
 * RFC 5322 character-scanner that strips nested `(...)` comments (handling `\` escapes)
 * into a single separating space so adjacent tokens cannot fuse, keeps `"..."` quoted
 * strings intact, and splits clauses ONLY on unquoted `;` at comment depth 0.
 * Fails closed on unbalanced parens, unclosed quotes, or stray backslashes.
 */
function splitAuthClauses(value: string): string[] | null {
  const clauses: string[] = [];
  let current = "";
  let commentDepth = 0;
  let inQuote = false;
  let escaped = false;

  for (let i = 0; i < value.length; i++) {
    const ch = value[i];

    if (inQuote) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuote = false;
      }
      continue;
    }

    if (commentDepth > 0) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === "(") {
        commentDepth++;
      } else if (ch === ")") {
        commentDepth--;
        if (commentDepth === 0) {
          current += " ";
        }
      }
      continue;
    }

    if (ch === "(") {
      commentDepth = 1;
    } else if (ch === '"') {
      inQuote = true;
      current += ch;
    } else if (ch === ";") {
      clauses.push(current);
      current = "";
    } else if (ch === ")" || ch === "\\") {
      return null;
    } else {
      current += ch;
    }
  }

  if (commentDepth !== 0 || inQuote || escaped) return null;
  clauses.push(current);
  return clauses;
}

function tokenizeAuthClause(clause: string): AuthToken[] | null {
  const tokens: AuthToken[] = [];
  let i = 0;

  while (i < clause.length) {
    const ch = clause[i];
    if (ch === " " || ch === "\t") {
      i++;
      continue;
    }
    if (ch === "=") {
      tokens.push({ kind: "eq" });
      i++;
      continue;
    }
    if (ch === '"') {
      i++;
      let unescaped = "";
      let closed = false;
      while (i < clause.length) {
        const qch = clause[i++];
        if (qch === "\\") {
          if (i >= clause.length) return null;
          unescaped += clause[i++];
        } else if (qch === '"') {
          closed = true;
          break;
        } else {
          unescaped += qch;
        }
      }
      if (!closed) return null;
      tokens.push({ kind: "word", value: unescaped, quoted: true });
      continue;
    }

    let word = "";
    while (i < clause.length) {
      const wch = clause[i];
      if (wch === " " || wch === "\t" || wch === "=" || wch === '"') break;
      word += wch;
      i++;
    }
    tokens.push({ kind: "word", value: word, quoted: false });
  }

  return tokens;
}

function isExactAuthservId(tokens: AuthToken[]): boolean {
  return (
    tokens.length === 1 &&
    tokens[0].kind === "word" &&
    !tokens[0].quoted &&
    tokens[0].value.toLowerCase() === AUTHSERV_ID
  );
}

function isValidArcInstance(tokens: AuthToken[]): boolean {
  if (tokens.length !== 3) return false;
  const [keyTok, eqTok, valTok] = tokens;
  if (keyTok.kind !== "word" || keyTok.quoted || keyTok.value.toLowerCase() !== "i") {
    return false;
  }
  if (eqTok.kind !== "eq") return false;
  if (valTok.kind !== "word" || valTok.quoted || !POSITIVE_INT_RE.test(valTok.value)) {
    return false;
  }
  return Number.isSafeInteger(Number(valTok.value));
}

function isProtonForwardEnvelope(envelopeFrom: string): boolean {
  return envelopeFrom.trim().toLowerCase().endsWith(`@${PROTON_FORWARD_DOMAIN}`);
}

function buildProtonForwardEnvelope(
  owner: string,
  envelopeTo: string,
): string | null {
  const ownerParts = owner.trim().toLowerCase().split("@");
  const toParts = envelopeTo.trim().toLowerCase().split("@");
  if (
    ownerParts.length !== 2 ||
    !ownerParts[0] ||
    !ownerParts[1] ||
    toParts.length !== 2 ||
    !toParts[0] ||
    !toParts[1]
  ) {
    return null;
  }
  return `${ownerParts[0]}=${ownerParts[1]}+${toParts[0]}=${toParts[1]}@${PROTON_FORWARD_DOMAIN}`;
}

function findMatchingProtonForwardOwner(
  envelopeFrom: string,
  envelopeTo: string,
  allowedSenders: string[],
): string | null {
  const normalizedFrom = envelopeFrom.trim().toLowerCase();
  for (const rawOwner of allowedSenders) {
    const owner = rawOwner.trim().toLowerCase();
    const expected = buildProtonForwardEnvelope(owner, envelopeTo);
    if (expected && normalizedFrom === expected) {
      return owner;
    }
  }
  return null;
}

function parseAuthHeaderClauses(
  value: string,
  kind: "ar" | "arc",
):
  | { ok: true; clauses: string[]; startIdx: number; syntaxError: VerifyErrorCode }
  | { ok: false; errorCode: VerifyErrorCode } {
  const syntaxError: VerifyErrorCode =
    kind === "ar" ? "invalid_ar_syntax" : "invalid_arc_syntax";

  const clauses = splitAuthClauses(value);
  if (!clauses) return { ok: false, errorCode: syntaxError };

  // Drop at most one trailing empty clause caused by a final semicolon.
  if (clauses.length > 0 && clauses[clauses.length - 1].trim() === "") {
    clauses.pop();
  }

  let idx = 0;
  if (kind === "arc") {
    if (idx >= clauses.length) return { ok: false, errorCode: "invalid_arc_instance" };
    const instanceTokens = tokenizeAuthClause(clauses[idx++]);
    if (!instanceTokens) return { ok: false, errorCode: syntaxError };
    if (!isValidArcInstance(instanceTokens)) {
      return { ok: false, errorCode: "invalid_arc_instance" };
    }
  }

  if (idx >= clauses.length) return { ok: false, errorCode: "untrusted_authserv_id" };
  const authservTokens = tokenizeAuthClause(clauses[idx++]);
  if (!authservTokens) return { ok: false, errorCode: syntaxError };
  if (!isExactAuthservId(authservTokens)) {
    return { ok: false, errorCode: "untrusted_authserv_id" };
  }

  return { ok: true, clauses, startIdx: idx, syntaxError };
}

function validateDmarcAuthHeader(
  value: string,
  kind: "ar" | "arc",
): { ok: true; dmarcHeaderFromDomain: string } | { ok: false; errorCode: VerifyErrorCode } {
  const parsed = parseAuthHeaderClauses(value, kind);
  if (!parsed.ok) return parsed;
  const { clauses, startIdx, syntaxError } = parsed;

  let dmarcTokens: AuthToken[] | null = null;
  for (let i = startIdx; i < clauses.length; i++) {
    const tokens = tokenizeAuthClause(clauses[i]);
    if (!tokens) return { ok: false, errorCode: syntaxError };
    if (tokens.length === 0) return { ok: false, errorCode: syntaxError };

    const first = tokens[0];
    if (first.kind !== "word" || first.quoted) continue;
    if (first.value.toLowerCase() !== "dmarc") continue;

    if (
      tokens.length < 3 ||
      tokens[1].kind !== "eq" ||
      tokens[2].kind !== "word" ||
      tokens[2].quoted
    ) {
      return { ok: false, errorCode: syntaxError };
    }
    if (dmarcTokens !== null) {
      return { ok: false, errorCode: "dmarc_multiple" };
    }
    dmarcTokens = tokens;
  }

  if (dmarcTokens === null) {
    return { ok: false, errorCode: "dmarc_missing" };
  }

  const resultTok = dmarcTokens[2];
  if (resultTok.kind !== "word" || resultTok.value.toLowerCase() !== "pass") {
    return { ok: false, errorCode: "dmarc_not_pass" };
  }

  let headerFromDomain: string | null = null;
  for (let i = 3; i < dmarcTokens.length; i += 3) {
    const propTok = dmarcTokens[i];
    const eqTok = dmarcTokens[i + 1];
    const valTok = dmarcTokens[i + 2];
    if (
      !propTok ||
      !eqTok ||
      !valTok ||
      propTok.kind !== "word" ||
      propTok.quoted ||
      eqTok.kind !== "eq" ||
      valTok.kind !== "word" ||
      valTok.value.length === 0
    ) {
      return { ok: false, errorCode: syntaxError };
    }

    if (propTok.value.toLowerCase() === "header.from") {
      if (headerFromDomain !== null) {
        return { ok: false, errorCode: "dmarc_domain_mismatch" };
      }
      headerFromDomain = valTok.value.trim().toLowerCase();
    }
  }

  if (!headerFromDomain || headerFromDomain.includes("@") || /\s/.test(headerFromDomain)) {
    return { ok: false, errorCode: "dmarc_domain_mismatch" };
  }

  return { ok: true, dmarcHeaderFromDomain: headerFromDomain };
}

function validateSpfMailFromAuthHeader(
  value: string,
  kind: "ar" | "arc",
): { ok: true; spfMailFrom: string } | { ok: false; errorCode: VerifyErrorCode } {
  const parsed = parseAuthHeaderClauses(value, kind);
  if (!parsed.ok) return parsed;
  const { clauses, startIdx, syntaxError } = parsed;

  let matched: { result: string; mailFrom: string } | null = null;
  for (let i = startIdx; i < clauses.length; i++) {
    const tokens = tokenizeAuthClause(clauses[i]);
    if (!tokens || tokens.length === 0) {
      return { ok: false, errorCode: syntaxError };
    }

    const first = tokens[0];
    if (first.kind !== "word" || first.quoted) continue;
    if (first.value.toLowerCase() !== "spf") continue;

    if (
      tokens.length < 3 ||
      tokens[1].kind !== "eq" ||
      tokens[2].kind !== "word" ||
      tokens[2].quoted
    ) {
      return { ok: false, errorCode: syntaxError };
    }

    let mailFrom: string | null = null;
    for (let j = 3; j < tokens.length; j += 3) {
      const propTok = tokens[j];
      const eqTok = tokens[j + 1];
      const valTok = tokens[j + 2];
      if (
        !propTok ||
        !eqTok ||
        !valTok ||
        propTok.kind !== "word" ||
        propTok.quoted ||
        eqTok.kind !== "eq" ||
        valTok.kind !== "word" ||
        valTok.value.length === 0
      ) {
        return { ok: false, errorCode: syntaxError };
      }

      if (propTok.value.toLowerCase() === "smtp.mailfrom") {
        if (mailFrom !== null) {
          return { ok: false, errorCode: "spf_mailfrom_mismatch" };
        }
        mailFrom = valTok.value.trim().toLowerCase();
      }
    }

    // Ignore spf= clauses without smtp.mailfrom (e.g. Cloudflare's smtp.helo= clause).
    if (mailFrom === null) continue;

    if (matched !== null) {
      return { ok: false, errorCode: "spf_multiple" };
    }
    matched = { result: tokens[2].value.toLowerCase(), mailFrom };
  }

  if (matched === null) {
    return { ok: false, errorCode: "spf_missing" };
  }
  if (matched.result !== "pass") {
    return { ok: false, errorCode: "spf_not_pass" };
  }
  return { ok: true, spfMailFrom: matched.mailFrom };
}

function findNonTraceBefore(fields: HeaderField[], limitIdx: number): boolean {
  for (let i = 0; i < limitIdx; i++) {
    if (!TRACE_HEADERS.has(fields[i].name)) return true;
  }
  return false;
}

/**
 * Verifies unfolded email headers fail-closed by header position before the body is buffered.
 * Never uses `Headers.get()`, which joins duplicate fields and allows spoofed DMARC passes.
 */
export function verifyHeaders(
  headerBytes: Uint8Array,
  opts: { envelopeFrom?: string; envelopeTo: string; allowedSenders: string[] },
): VerifyHeadersResult {
  const fields = parseAndUnfoldHeaders(headerBytes);
  if (!fields) {
    return { ok: false, errorCode: "invalid_header_syntax" };
  }

  const arIdx = fields.findIndex((f) => f.name === "authentication-results");
  if (arIdx === -1) {
    return {
      ok: false,
      errorCode: "missing_ar",
      headerNames: sanitizeHeaderNames(fields.map((f) => f.name)),
    };
  }
  const arcIdx = fields.findIndex((f) => f.name === "arc-authentication-results");
  if (arcIdx === -1) {
    return {
      ok: false,
      errorCode: "missing_arc",
      headerNames: sanitizeHeaderNames(fields.map((f) => f.name)),
    };
  }

  // Check whichever auth header appears earlier first so the reported prefix is exact.
  const firstChecks: Array<{
    idx: number;
    errorCode: "non_trace_before_ar" | "non_trace_before_arc";
  }> =
    arcIdx < arIdx
      ? [
          { idx: arcIdx, errorCode: "non_trace_before_arc" },
          { idx: arIdx, errorCode: "non_trace_before_ar" },
        ]
      : [
          { idx: arIdx, errorCode: "non_trace_before_ar" },
          { idx: arcIdx, errorCode: "non_trace_before_arc" },
        ];
  for (const check of firstChecks) {
    if (findNonTraceBefore(fields, check.idx)) {
      return {
        ok: false,
        errorCode: check.errorCode,
        headerNames: sanitizeHeaderNames(fields.slice(0, check.idx).map((f) => f.name)),
      };
    }
  }

  const envelopeTo = opts.envelopeTo.trim().toLowerCase();
  const isProtonForward =
    typeof opts.envelopeFrom === "string" &&
    isProtonForwardEnvelope(opts.envelopeFrom);

  if (isProtonForward) {
    const normalizedEnvelopeFrom = opts.envelopeFrom!.trim().toLowerCase();
    const route = routeRecipient(envelopeTo);
    if (!route.ok || route.collection !== "inbox") {
      return { ok: false, errorCode: "auto_forward_inbox_only" };
    }

    const matchedOwner = findMatchingProtonForwardOwner(
      normalizedEnvelopeFrom,
      envelopeTo,
      opts.allowedSenders,
    );
    if (!matchedOwner) {
      return { ok: false, errorCode: "auto_forward_envelope_mismatch" };
    }

    const arCheck = validateSpfMailFromAuthHeader(fields[arIdx].value, "ar");
    if (!arCheck.ok) return arCheck;
    if (arCheck.spfMailFrom !== normalizedEnvelopeFrom) {
      return { ok: false, errorCode: "spf_mailfrom_mismatch" };
    }

    const arcCheck = validateSpfMailFromAuthHeader(fields[arcIdx].value, "arc");
    if (!arcCheck.ok) return arcCheck;
    if (arcCheck.spfMailFrom !== normalizedEnvelopeFrom) {
      return { ok: false, errorCode: "spf_mailfrom_mismatch" };
    }

    // Check only the first X-Pm-Forwarded-From so an external sender cannot DoS via a lower injected header.
    const xPmFields = fields.filter((f) => f.name === "x-pm-forwarded-from");
    if (xPmFields.length === 0) {
      return { ok: false, errorCode: "forwarded_from_mismatch" };
    }
    const parsedForwardedFrom = addressParser(xPmFields[0].value);
    if (
      parsedForwardedFrom.length !== 1 ||
      parsedForwardedFrom[0].group !== undefined ||
      typeof parsedForwardedFrom[0].address !== "string"
    ) {
      return { ok: false, errorCode: "forwarded_from_mismatch" };
    }
    const forwardedBy = parsedForwardedFrom[0].address.trim().toLowerCase();
    if (forwardedBy !== matchedOwner) {
      return { ok: false, errorCode: "forwarded_from_mismatch" };
    }

    const fromFields = fields.filter((f) => f.name === "from");
    if (fromFields.length === 0) return { ok: false, errorCode: "missing_from" };
    if (fromFields.length > 1) return { ok: false, errorCode: "duplicate_from" };

    const parsedFrom = addressParser(fromFields[0].value);
    if (
      parsedFrom.length !== 1 ||
      parsedFrom[0].group !== undefined ||
      typeof parsedFrom[0].address !== "string"
    ) {
      return { ok: false, errorCode: "invalid_from" };
    }
    const from = parsedFrom[0].address.trim().toLowerCase();
    if (!SIMPLE_EMAIL_RE.test(from)) {
      return { ok: false, errorCode: "invalid_from" };
    }

    const midFields = fields.filter((f) => f.name === "message-id");
    if (midFields.length === 0) return { ok: false, errorCode: "missing_message_id" };
    if (midFields.length > 1) return { ok: false, errorCode: "duplicate_message_id" };
    const messageId = midFields[0].value.trim();
    if (messageId.length === 0) {
      return { ok: false, errorCode: "invalid_message_id" };
    }

    return {
      ok: true,
      mode: "proton_auto_forward",
      from,
      to: envelopeTo,
      messageId,
      forwardedBy,
    };
  }

  const arCheck = validateDmarcAuthHeader(fields[arIdx].value, "ar");
  if (!arCheck.ok) return arCheck;

  const arcCheck = validateDmarcAuthHeader(fields[arcIdx].value, "arc");
  if (!arcCheck.ok) return arcCheck;

  const fromFields = fields.filter((f) => f.name === "from");
  if (fromFields.length === 0) return { ok: false, errorCode: "missing_from" };
  if (fromFields.length > 1) return { ok: false, errorCode: "duplicate_from" };

  // Parse unflattened so RFC 5322 group syntax (e.g. `Team: owner@example.com;`) is rejected.
  const parsedFrom = addressParser(fromFields[0].value);
  if (
    parsedFrom.length !== 1 ||
    parsedFrom[0].group !== undefined ||
    typeof parsedFrom[0].address !== "string"
  ) {
    return { ok: false, errorCode: "invalid_from" };
  }
  const from = parsedFrom[0].address.trim().toLowerCase();
  if (!SIMPLE_EMAIL_RE.test(from)) {
    return { ok: false, errorCode: "invalid_from" };
  }
  const allowedSet = new Set(opts.allowedSenders.map((s) => s.trim().toLowerCase()));
  if (!allowedSet.has(from)) {
    return { ok: false, errorCode: "sender_not_allowed" };
  }

  const fromDomain = from.slice(from.lastIndexOf("@") + 1);
  if (
    arCheck.dmarcHeaderFromDomain !== fromDomain ||
    arcCheck.dmarcHeaderFromDomain !== fromDomain
  ) {
    return { ok: false, errorCode: "dmarc_domain_mismatch" };
  }

  const toFields = fields.filter((f) => f.name === "to");
  if (toFields.length === 0) return { ok: false, errorCode: "missing_to" };
  if (toFields.length > 1) return { ok: false, errorCode: "duplicate_to" };

  const parsedTo = addressParser(toFields[0].value, { flatten: true });
  const toAddresses = parsedTo
    .map((entry) =>
      typeof entry.address === "string" ? entry.address.trim().toLowerCase() : "",
    )
    .filter((addr) => addr.length > 0 && addr.includes("@"));
  if (toAddresses.length === 0) {
    return { ok: false, errorCode: "invalid_to" };
  }
  if (!toAddresses.includes(envelopeTo)) {
    return { ok: false, errorCode: "to_mismatch" };
  }

  const midFields = fields.filter((f) => f.name === "message-id");
  if (midFields.length === 0) return { ok: false, errorCode: "missing_message_id" };
  if (midFields.length > 1) return { ok: false, errorCode: "duplicate_message_id" };
  const messageId = midFields[0].value.trim();
  if (messageId.length === 0) {
    return { ok: false, errorCode: "invalid_message_id" };
  }

  return { ok: true, mode: "direct", from, to: envelopeTo, messageId };
}
