export interface CustomPiiRule {
  label: string;
  pattern: string;
}

export interface AnonymizerOwnerConfig {
  names: string[];
  emails: string[];
  phones: string[];
  addresses: string[];
  bankAccounts: string[];
  custom: CustomPiiRule[];
}

export interface AnonymizerProfileV1 {
  v: 1;
  owner: AnonymizerOwnerConfig;
}

export interface RedactionSpan {
  start: number;
  end: number;
  placeholder: string;
  category: string;
}

export interface AnonymizeResult {
  text: string;
  spans: RedactionSpan[];
  count: number;
}

export type ProfileValidationResult =
  | { ok: true; profile: AnonymizerProfileV1 }
  | { ok: false; error: string };

interface CandidateSpan {
  start: number;
  end: number;
  placeholder: string;
  category: string;
  priority: number;
}

interface FoldedText {
  folded: string;
  startMap: number[];
  endMap: number[];
}

interface StemToken {
  prefix: string;
  isWildcard: boolean;
}

export const ANONYMIZER_LIMITS = {
  MAX_TOTAL_ENTRIES: 200,
  MAX_ENTRY_CHARS: 128,
  MIN_LITERAL_CHARS: 3,
  MIN_WILDCARD_STEM_CHARS: 3,
  MAX_PROFILE_JSON_BYTES: 32 * 1024,
  CUSTOM_LABEL_RE: /^[A-Z0-9_]{1,24}$/,
} as const;

const ROOT_KEYS = ["v", "owner"];
const OWNER_KEYS = ["names", "emails", "phones", "addresses", "bankAccounts", "custom"];
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const EMAIL_ENTRY_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LETTER_RE = /\p{L}/u;
const WORD_CHAR_RE = /[\p{L}\p{N}]/u;
const COMBINING_MARK_RE = /\p{M}+/gu;
const SEPARATOR_CHARS = new Set([" ", "\t", "\n", "\r", "\u00a0", "\u202f", ","]);
const PHONE_SEP_CHARS = new Set([" ", "-", ".", "(", ")", "\u00a0", "\u202f"]);
const BANK_SEP_CHARS = new Set([" ", "-", "\u00a0", "\u202f"]);

const JWT_RE =
  /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g;
const SECRET_PREFIX_RE =
  /(?<![A-Za-z0-9_-])((?:sk_live_|sk_test_|sk-|ghp_|gho_|glpat-|xoxb-|xoxp-|AIza|AKIA|npm_)[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g;
const BARE_URL_RE = /(?:https?:\/\/|(?:mailto|tel):)[^\s<>)"']+/gi;
const FATAL_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const EXPLICIT_AUTH_PARAM_RE =
  /^(?:otp(?:_?token)?|mid_?(?:token|sig)|(?:access|refresh|id|auth|login|magic|reset|verify|session)_?token|session_?id|(?:x-)?api_?key|(?:client|private)_?(?:secret|key)|pass(?:word|wd|code)|x-(?:amz|goog)-(?:signature|security-token|credential)|jwt|bearer)$/;
const BROAD_AUTH_PARAM_RE =
  /^(?:token|tok|auth|sig|signature|secret|key|ticket|nonce|hmac|code)$/;
const OPAQUE_TOKEN_VAL_RE = /^[A-Za-z0-9._~+/=-]+$/;

const TWO_DIGIT_E164_CCS = new Set([
  "20", "27", "30", "31", "32", "33", "34", "36", "39",
  "40", "41", "43", "44", "45", "46", "47", "48", "49",
  "51", "52", "53", "54", "55", "56", "57", "58",
  "60", "61", "62", "63", "64", "65", "66",
  "81", "82", "84", "86",
  "90", "91", "92", "93", "94", "95", "98",
]);

function isAuthParamPair(rawKey: string, rawVal: string): boolean {
  const key = rawKey.toLowerCase();
  const val = rawVal.trim();
  if (val.length < 8) return false;
  if (EXPLICIT_AUTH_PARAM_RE.test(key)) return true;
  if (
    BROAD_AUTH_PARAM_RE.test(key) &&
    val.length >= 16 &&
    OPAQUE_TOKEN_VAL_RE.test(val)
  ) {
    if (val.length >= 24 || (/[A-Za-z]/.test(val) && /\d/.test(val))) {
      return true;
    }
  }
  return false;
}

function urlContainsAuthToken(rawUrl: string, depth = 0): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
    if (isAuthParamPair(rawKey, rawVal)) return true;
    if (depth < 1) {
      const trimmedVal = rawVal.trim();
      if (/^https?:\/\//i.test(trimmedVal) && urlContainsAuthToken(trimmedVal, depth + 1)) {
        return true;
      }
    }
  }
  if (parsed.hash && parsed.hash.length > 1 && parsed.hash.includes("=")) {
    let frag = parsed.hash.slice(1);
    if (frag.startsWith("/")) {
      const qIdx = frag.indexOf("?");
      frag = qIdx !== -1 ? frag.slice(qIdx + 1) : "";
    }
    if (frag) {
      const parts = frag.split("&");
      for (let i = 0; i < parts.length; i++) {
        const eqIdx = parts[i].indexOf("=");
        if (eqIdx <= 0) continue;
        const k = safeDecodeUrlCopy(parts[i].slice(0, eqIdx), true);
        const v = safeDecodeUrlCopy(parts[i].slice(eqIdx + 1), true);
        if (isAuthParamPair(k, v)) return true;
      }
    }
  }
  return false;
}

export function createEmptyProfile(): AnonymizerProfileV1 {
  return {
    v: 1,
    owner: {
      names: [],
      emails: [],
      phones: [],
      addresses: [],
      bankAccounts: [],
      custom: [],
    },
  };
}

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: string[]): boolean {
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    if (allowed.indexOf(keys[i]) === -1) return false;
  }
  return true;
}

function isAsciiDigit(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

function isAsciiAlphaNum(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122)
  );
}

function isEmailLocalChar(ch: string): boolean {
  if (isAsciiAlphaNum(ch)) return true;
  return ch === "." || ch === "_" || ch === "%" || ch === "+" || ch === "-";
}

function isEmailDomainChar(ch: string): boolean {
  if (isAsciiAlphaNum(ch)) return true;
  return ch === "." || ch === "-";
}

function isWordCharAt(str: string, idx: number): boolean {
  if (idx < 0 || idx >= str.length) return false;
  return WORD_CHAR_RE.test(str[idx]);
}

function isLetterAt(str: string, idx: number): boolean {
  if (idx < 0 || idx >= str.length) return false;
  return LETTER_RE.test(str[idx]);
}

const EXTRA_LATIN_FOLDS: Readonly<Record<string, string>> = Object.freeze({
  "\u0142": "l", // ł
  "\u0141": "l", // Ł
  "\u00df": "ss", // ß
  "\u1e9e": "ss", // ẞ
  "\u00f8": "o", // ø
  "\u00d8": "o", // Ø
  "\u0111": "d", // đ
  "\u0110": "d", // Đ
  "\u00e6": "ae", // æ
  "\u00c6": "ae", // Æ
  "\u0153": "oe", // œ
  "\u0152": "oe", // Œ
});

export function foldChar(ch: string): string {
  const extra = EXTRA_LATIN_FOLDS[ch];
  if (extra !== undefined) return extra;
  return ch.toLowerCase().normalize("NFD").replace(COMBINING_MARK_RE, "");
}

export function foldSimple(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const len = cp > 0xffff ? 2 : 1;
    out += foldChar(input.slice(i, i + len));
    i += len;
  }
  return out;
}

export function foldWithOffsets(input: string): FoldedText {
  let folded = "";
  const startMap: number[] = [];
  const endMap: number[] = [];
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const len = cp > 0xffff ? 2 : 1;
    const f = foldChar(input.slice(i, i + len));
    if (f.length === 0) {
      if (endMap.length > 0) {
        endMap[endMap.length - 1] = i + len;
      }
    } else {
      for (let j = 0; j < f.length; j++) {
        startMap.push(i);
        endMap.push(i + len);
      }
      folded += f;
    }
    i += len;
  }
  return { folded, startMap, endMap };
}

function parseStemTokens(pattern: string): { ok: true; tokens: StemToken[] } | { ok: false; error: string } {
  const parts = pattern.split(/[\s,]+/).filter(Boolean);
  if (parts.length === 0) {
    return { ok: false, error: "Pattern must not be empty" };
  }
  const tokens: StemToken[] = [];
  let totalNonSep = 0;
  let maxPrefixLen = 0;
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i];
    const starIdx = raw.indexOf("*");
    if (starIdx !== -1 && starIdx !== raw.length - 1) {
      return { ok: false, error: "Wildcard '*' is only allowed at the end of a word" };
    }
    const isWildcard = starIdx === raw.length - 1;
    const prefixRaw = isWildcard ? raw.slice(0, -1) : raw;
    if (prefixRaw.length === 0) {
      return { ok: false, error: "Bare '*' wildcard is not allowed" };
    }
    if (
      isWildcard &&
      parts.length === 1 &&
      prefixRaw.length < ANONYMIZER_LIMITS.MIN_WILDCARD_STEM_CHARS
    ) {
      return {
        ok: false,
        error: `Wildcard stem must be at least ${ANONYMIZER_LIMITS.MIN_WILDCARD_STEM_CHARS} characters`,
      };
    }
    if (prefixRaw.length > maxPrefixLen) maxPrefixLen = prefixRaw.length;
    totalNonSep += prefixRaw.length;
    tokens.push({ prefix: foldSimple(prefixRaw), isWildcard });
  }
  if (totalNonSep < ANONYMIZER_LIMITS.MIN_LITERAL_CHARS || maxPrefixLen < 2) {
    return {
      ok: false,
      error: `Entry must be at least ${ANONYMIZER_LIMITS.MIN_LITERAL_CHARS} characters`,
    };
  }
  return { ok: true, tokens };
}

function extractPhoneInfo(raw: string): { core: string; fullDigits: string } | null {
  const trimmed = raw.trim();
  const digits = trimmed.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 18) return null;

  if (trimmed.startsWith("+") || trimmed.startsWith("00")) {
    const withoutPrefix = trimmed.startsWith("+") ? trimmed.slice(1) : trimmed.slice(2);
    const sepMatch = /^(\d{1,3})[\s\-./()]+(.+)$/.exec(withoutPrefix);
    if (sepMatch) {
      const natDigits = sepMatch[2].replace(/\D/g, "");
      if (natDigits.length >= 7) {
        return { core: natDigits, fullDigits: digits };
      }
    }
    const compact = withoutPrefix.replace(/\D/g, "");
    if (compact.length >= 10) {
      // Exact prefix-free ITU-T E.164 country-code lengths (1, 2, or 3 digits).
      if ((compact[0] === "1" || compact[0] === "7") && compact.length - 1 >= 7) {
        return { core: compact.slice(1), fullDigits: digits };
      }
      if (TWO_DIGIT_E164_CCS.has(compact.slice(0, 2)) && compact.length - 2 >= 7) {
        return { core: compact.slice(2), fullDigits: digits };
      }
      if (compact.length - 3 >= 7) {
        return { core: compact.slice(3), fullDigits: digits };
      }
    }
  }
  return { core: digits, fullDigits: digits };
}

export function validateAnonymizerProfile(raw: unknown): ProfileValidationResult {
  if (!isPlainObj(raw)) {
    return { ok: false, error: "Profile must be a JSON object" };
  }
  if (!hasOnlyKeys(raw, ROOT_KEYS)) {
    return { ok: false, error: "Profile contains unrecognized top-level keys" };
  }
  if (raw.v !== 1) {
    return { ok: false, error: "Profile version v must be 1" };
  }
  if (!isPlainObj(raw.owner) || !hasOnlyKeys(raw.owner, OWNER_KEYS)) {
    return { ok: false, error: "Invalid owner section in profile" };
  }

  const ow = raw.owner;
  let totalEntries = 0;

  const validateStringList = (
    val: unknown,
    field: string,
    checkItem: (s: string) => string | null,
    normalize?: (s: string) => string,
  ): { ok: true; list: string[] } | { ok: false; error: string } => {
    if (!Array.isArray(val)) {
      return { ok: false, error: `owner.${field} must be an array` };
    }
    const seen = new Set<string>();
    const list: string[] = [];
    for (let i = 0; i < val.length; i++) {
      const entry = val[i];
      if (typeof entry !== "string") {
        return { ok: false, error: `owner.${field} entries must be strings` };
      }
      const trimmed = entry.trim();
      if (!trimmed) {
        return { ok: false, error: `owner.${field} must not contain empty strings` };
      }
      if (CONTROL_CHAR_RE.test(trimmed)) {
        return { ok: false, error: `owner.${field} must not contain control characters` };
      }
      if (trimmed.length > ANONYMIZER_LIMITS.MAX_ENTRY_CHARS) {
        return {
          ok: false,
          error: `owner.${field} entries must be at most ${ANONYMIZER_LIMITS.MAX_ENTRY_CHARS} chars`,
        };
      }
      const err = checkItem(trimmed);
      if (err) {
        return { ok: false, error: `owner.${field}: ${err}` };
      }
      const finalVal = normalize ? normalize(trimmed) : trimmed;
      if (!seen.has(finalVal)) {
        seen.add(finalVal);
        list.push(finalVal);
      }
      totalEntries++;
      if (totalEntries > ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES) {
        return {
          ok: false,
          error: `Profile exceeds maximum of ${ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES} total entries`,
        };
      }
    }
    return { ok: true, list };
  };

  const checkStemEntry = (s: string): string | null => {
    const res = parseStemTokens(s);
    return res.ok ? null : res.error;
  };

  const namesRes = validateStringList(ow.names, "names", checkStemEntry);
  if (!namesRes.ok) return namesRes;

  const emailsRes = validateStringList(
    ow.emails,
    "emails",
    (s) => (EMAIL_ENTRY_RE.test(s) ? null : "invalid email address"),
    (s) => s.toLowerCase(),
  );
  if (!emailsRes.ok) return emailsRes;

  const phonesRes = validateStringList(ow.phones, "phones", (s) =>
    extractPhoneInfo(s) ? null : "phone must contain at least 7 digits",
  );
  if (!phonesRes.ok) return phonesRes;

  const addressesRes = validateStringList(ow.addresses, "addresses", checkStemEntry);
  if (!addressesRes.ok) return addressesRes;

  const banksRes = validateStringList(ow.bankAccounts, "bankAccounts", (s) => {
    const stripped = s.replace(/[\s\-\u00a0\u202f]/g, "");
    if (stripped.length < 6) return "bank account or IBAN must be at least 6 chars";
    return null;
  });
  if (!banksRes.ok) return banksRes;

  if (!Array.isArray(ow.custom)) {
    return { ok: false, error: "owner.custom must be an array" };
  }
  const custom: CustomPiiRule[] = [];
  for (let i = 0; i < ow.custom.length; i++) {
    const item = ow.custom[i];
    if (!isPlainObj(item) || !hasOnlyKeys(item, ["label", "pattern"])) {
      return { ok: false, error: "owner.custom entries must have label and pattern only" };
    }
    if (typeof item.label !== "string" || typeof item.pattern !== "string") {
      return { ok: false, error: "owner.custom label and pattern must be strings" };
    }
    const label = item.label.trim().toUpperCase();
    const pattern = item.pattern.trim();
    if (!ANONYMIZER_LIMITS.CUSTOM_LABEL_RE.test(label)) {
      return { ok: false, error: "Custom rule label must match ^[A-Z0-9_]{1,24}$" };
    }
    if (CONTROL_CHAR_RE.test(pattern)) {
      return { ok: false, error: "Custom rule pattern must not contain control characters" };
    }
    if (pattern.length > ANONYMIZER_LIMITS.MAX_ENTRY_CHARS) {
      return {
        ok: false,
        error: `Custom rule pattern must be at most ${ANONYMIZER_LIMITS.MAX_ENTRY_CHARS} chars`,
      };
    }
    const pRes = parseStemTokens(pattern);
    if (!pRes.ok) {
      return { ok: false, error: `owner.custom (${label}): ${pRes.error}` };
    }
    custom.push({ label, pattern });
    totalEntries++;
    if (totalEntries > ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES) {
      return {
        ok: false,
        error: `Profile exceeds maximum of ${ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES} total entries`,
      };
    }
  }

  const profile: AnonymizerProfileV1 = {
    v: 1,
    owner: {
      names: namesRes.list,
      emails: emailsRes.list,
      phones: phonesRes.list,
      addresses: addressesRes.list,
      bankAccounts: banksRes.list,
      custom,
    },
  };

  const jsonBytes = new TextEncoder().encode(JSON.stringify(profile)).byteLength;
  if (jsonBytes > ANONYMIZER_LIMITS.MAX_PROFILE_JSON_BYTES) {
    return { ok: false, error: "Profile JSON exceeds 32 KB limit" };
  }

  return { ok: true, profile };
}

export function buildEffectiveProfile(
  profile: AnonymizerProfileV1 | null | undefined,
  autoSeededEmails: string[],
): AnonymizerProfileV1 {
  const base = profile ?? createEmptyProfile();
  const seen = new Set<string>();
  const mergedEmails: string[] = [];
  for (let i = 0; i < base.owner.emails.length; i++) {
    const e = base.owner.emails[i].trim().toLowerCase();
    if (e && !seen.has(e)) {
      seen.add(e);
      mergedEmails.push(e);
    }
  }
  for (let i = 0; i < autoSeededEmails.length; i++) {
    const e = autoSeededEmails[i].trim().toLowerCase();
    if (e && !seen.has(e)) {
      seen.add(e);
      mergedEmails.push(e);
    }
  }
  return {
    v: 1,
    owner: {
      names: base.owner.names.slice(),
      emails: mergedEmails,
      phones: base.owner.phones.slice(),
      addresses: base.owner.addresses.slice(),
      bankAccounts: base.owner.bankAccounts.slice(),
      custom: base.owner.custom.map((r) => ({ label: r.label, pattern: r.pattern })),
    },
  };
}

function addStemMatches(
  foldedObj: FoldedText,
  input: string,
  pattern: string,
  out: CandidateSpan[],
  spec: { placeholder: string; category: string; priority: number },
): void {
  const parsed = parseStemTokens(pattern);
  if (!parsed.ok) return;
  const tokens = parsed.tokens;
  const f = foldedObj.folded;
  const first = tokens[0];

  let searchFrom = 0;
  while (searchFrom <= f.length - first.prefix.length) {
    const hit = f.indexOf(first.prefix, searchFrom);
    if (hit === -1) break;
    searchFrom = hit + 1;

    const origStart = foldedObj.startMap[hit];
    if (isWordCharAt(input, origStart - 1)) continue;

    let pos = hit + first.prefix.length;
    if (first.isWildcard) {
      while (pos < f.length && isLetterAt(f, pos)) pos++;
    }

    let matched = true;
    for (let t = 1; t < tokens.length; t++) {
      const sepStart = pos;
      while (pos < f.length && SEPARATOR_CHARS.has(f[pos])) pos++;
      if (pos === sepStart) {
        matched = false;
        break;
      }
      const tok = tokens[t];
      if (!f.startsWith(tok.prefix, pos)) {
        matched = false;
        break;
      }
      pos += tok.prefix.length;
      if (tok.isWildcard) {
        while (pos < f.length && isLetterAt(f, pos)) pos++;
      }
    }
    if (!matched) continue;

    const origEnd = foldedObj.endMap[pos - 1];
    if (isWordCharAt(input, origEnd)) continue;

    out.push({
      start: origStart,
      end: origEnd,
      placeholder: spec.placeholder,
      category: spec.category,
      priority: spec.priority,
    });
  }
}

function addEmailMatches(input: string, email: string, out: CandidateSpan[]): void {
  const lower = input.toLowerCase();
  const atIdx = email.indexOf("@");
  if (atIdx <= 0) return;
  const local = email.slice(0, atIdx).toLowerCase();
  const domainPart = email.slice(atIdx).toLowerCase(); // includes '@'

  let searchFrom = 0;
  while (searchFrom <= lower.length - domainPart.length) {
    const atPos = lower.indexOf(domainPart, searchFrom);
    if (atPos === -1) break;
    searchFrom = atPos + 1;

    const endPos = atPos + domainPart.length;
    if (endPos < lower.length && isEmailDomainChar(lower[endPos])) continue;

    let startPos = atPos;
    while (startPos > 0 && isEmailLocalChar(lower[startPos - 1])) {
      startPos--;
    }
    const candidateLocal = lower.slice(startPos, atPos);
    if (candidateLocal === local || candidateLocal.startsWith(local + "+")) {
      out.push({
        start: startPos,
        end: endPos,
        placeholder: "[OWNER_EMAIL]",
        category: "owner_email",
        priority: 2,
      });
    }
  }
}

function addPhoneMatches(input: string, rawPhone: string, out: CandidateSpan[]): void {
  const info = extractPhoneInfo(rawPhone);
  if (!info) return;
  const core = info.core;
  const digitPositions: number[] = [];
  const digitsChars: string[] = [];

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (isAsciiDigit(ch)) {
      digitPositions.push(i);
      digitsChars.push(ch);
    }
  }
  const allDigits = digitsChars.join("");
  let searchFrom = 0;
  while (searchFrom <= allDigits.length - core.length) {
    const dIdx = allDigits.indexOf(core, searchFrom);
    if (dIdx === -1) break;
    searchFrom = dIdx + 1;

    // Verify all separators between consecutive core digits are valid phone separators.
    let contiguous = true;
    for (let k = 0; k < core.length - 1; k++) {
      const a = digitPositions[dIdx + k];
      const b = digitPositions[dIdx + k + 1];
      for (let j = a + 1; j < b; j++) {
        if (!PHONE_SEP_CHARS.has(input[j])) {
          contiguous = false;
          break;
        }
      }
      if (!contiguous) break;
    }
    if (!contiguous) continue;

    const endOrig = digitPositions[dIdx + core.length - 1] + 1;
    if (endOrig < input.length && isAsciiDigit(input[endOrig])) continue;

    // Optionally extend left to consume +<1-3 digits> or 00<1-3 digits> country prefix.
    let startOrig = digitPositions[dIdx];
    let extended = false;
    for (let ccLen = 3; ccLen >= 1; ccLen--) {
      if (dIdx - ccLen < 0) continue;
      let prefixOk = true;
      for (let k = dIdx - ccLen; k < dIdx; k++) {
        const a = digitPositions[k];
        const b = digitPositions[k + 1];
        for (let j = a + 1; j < b; j++) {
          if (!PHONE_SEP_CHARS.has(input[j])) {
            prefixOk = false;
            break;
          }
        }
        if (!prefixOk) break;
      }
      if (!prefixOk) continue;

      const ccStartOrig = digitPositions[dIdx - ccLen];
      let plusPos = ccStartOrig - 1;
      while (plusPos >= 0 && input[plusPos] === "(") plusPos--;
      if (plusPos >= 0 && input[plusPos] === "+") {
        if (plusPos - 1 >= 0 && isAsciiDigit(input[plusPos - 1])) continue;
        startOrig = plusPos;
        extended = true;
        break;
      }
      if (
        dIdx - ccLen - 2 >= 0 &&
        allDigits[dIdx - ccLen - 2] === "0" &&
        allDigits[dIdx - ccLen - 1] === "0"
      ) {
        const z0 = digitPositions[dIdx - ccLen - 2];
        const z1 = digitPositions[dIdx - ccLen - 1];
        let zeroSepOk = true;
        for (let j = z0 + 1; j < z1; j++) {
          if (!PHONE_SEP_CHARS.has(input[j])) zeroSepOk = false;
        }
        for (let j = z1 + 1; j < ccStartOrig; j++) {
          if (!PHONE_SEP_CHARS.has(input[j])) zeroSepOk = false;
        }
        if (zeroSepOk && (z0 === 0 || !isAsciiDigit(input[z0 - 1]))) {
          startOrig = z0;
          extended = true;
          break;
        }
      }
    }

    if (!extended && startOrig > 0 && isAsciiDigit(input[startOrig - 1])) {
      continue;
    }

    // Consume an opening '(' if a matching ')' appears inside the area-code span (e.g. "(777) 123.456").
    if (
      !extended &&
      startOrig > 0 &&
      input[startOrig - 1] === "(" &&
      input.slice(startOrig, endOrig).indexOf(")") !== -1
    ) {
      startOrig--;
    }

    out.push({
      start: startOrig,
      end: endOrig,
      placeholder: "[OWNER_PHONE]",
      category: "owner_phone",
      priority: 2,
    });
  }
}

function addBankMatches(
  input: string,
  compactInput: string,
  origPositions: number[],
  rawAccount: string,
  out: CandidateSpan[],
): void {
  const needle = rawAccount.replace(/[\s\-\u00a0\u202f]/g, "").toUpperCase();
  if (needle.length < 6) return;

  let searchFrom = 0;
  while (searchFrom <= compactInput.length - needle.length) {
    const idx = compactInput.indexOf(needle, searchFrom);
    if (idx === -1) break;
    searchFrom = idx + 1;

    const origStart = origPositions[idx];
    const origEnd = origPositions[idx + needle.length - 1] + 1;

    // Ensure no stray non-separator character landed inside the span.
    let ok = true;
    for (let k = 0; k < needle.length - 1; k++) {
      const a = origPositions[idx + k];
      const b = origPositions[idx + k + 1];
      for (let j = a + 1; j < b; j++) {
        if (!BANK_SEP_CHARS.has(input[j])) {
          ok = false;
          break;
        }
      }
      if (!ok) break;
    }
    if (!ok) continue;

    if (origStart > 0 && isAsciiAlphaNum(input[origStart - 1])) continue;
    if (origEnd < input.length && isAsciiAlphaNum(input[origEnd])) continue;

    out.push({
      start: origStart,
      end: origEnd,
      placeholder: "[OWNER_IBAN]",
      category: "owner_iban",
      priority: 2,
    });
  }
}

function collectNonUrlCandidates(
  input: string,
  profile: AnonymizerProfileV1,
): CandidateSpan[] {
  const out: CandidateSpan[] = [];
  const foldedObj = foldWithOffsets(input);

  // Priority 2: Owner dictionary
  for (let i = 0; i < profile.owner.names.length; i++) {
    addStemMatches(foldedObj, input, profile.owner.names[i], out, {
      placeholder: "[OWNER_NAME]",
      category: "owner_name",
      priority: 2,
    });
  }
  for (let i = 0; i < profile.owner.addresses.length; i++) {
    addStemMatches(foldedObj, input, profile.owner.addresses[i], out, {
      placeholder: "[OWNER_ADDRESS]",
      category: "owner_address",
      priority: 2,
    });
  }
  for (let i = 0; i < profile.owner.custom.length; i++) {
    const rule = profile.owner.custom[i];
    const label = rule.label.trim().toUpperCase();
    addStemMatches(foldedObj, input, rule.pattern, out, {
      placeholder: `[OWNER_${label}]`,
      category: `owner_${label.toLowerCase()}`,
      priority: 2,
    });
  }
  for (let i = 0; i < profile.owner.emails.length; i++) {
    addEmailMatches(input, profile.owner.emails[i], out);
  }
  for (let i = 0; i < profile.owner.phones.length; i++) {
    addPhoneMatches(input, profile.owner.phones[i], out);
  }
  if (profile.owner.bankAccounts.length > 0) {
    const upperChars: string[] = [];
    const origPositions: number[] = [];
    for (let i = 0; i < input.length; i++) {
      const ch = input[i];
      if (BANK_SEP_CHARS.has(ch)) continue;
      upperChars.push(ch.toUpperCase());
      origPositions.push(i);
    }
    const compactInput = upperChars.join("");
    for (let i = 0; i < profile.owner.bankAccounts.length; i++) {
      addBankMatches(input, compactInput, origPositions, profile.owner.bankAccounts[i], out);
    }
  }

  // Priority 1: Always-on universal secret detectors
  JWT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = JWT_RE.exec(input)) !== null) {
    out.push({
      start: m.index,
      end: m.index + m[1].length,
      placeholder: "[SECRET]",
      category: "secret",
      priority: 1,
    });
  }

  SECRET_PREFIX_RE.lastIndex = 0;
  while ((m = SECRET_PREFIX_RE.exec(input)) !== null) {
    out.push({
      start: m.index,
      end: m.index + m[1].length,
      placeholder: "[SECRET]",
      category: "secret",
      priority: 1,
    });
  }

  return out;
}

function safeDecodeUrlCopy(rawUrl: string, plusAsSpace: boolean): string {
  const source = plusAsSpace ? rawUrl.replace(/\+/g, " ") : rawUrl;
  let out = "";
  for (let i = 0; i < source.length; ) {
    if (source[i] === "%" && i + 2 < source.length) {
      let j = i;
      const bytes: number[] = [];
      while (j + 2 < source.length && source[j] === "%") {
        const hex = source.slice(j + 1, j + 3);
        if (!/^[0-9A-Fa-f]{2}$/.test(hex)) break;
        bytes.push(parseInt(hex, 16));
        j += 3;
      }
      if (bytes.length > 0) {
        try {
          out += FATAL_UTF8_DECODER.decode(new Uint8Array(bytes));
          i = j;
          continue;
        } catch {
          // Fall through and decode byte-by-byte conservatively on invalid UTF-8 sequences.
          out += source.slice(i, i + 3);
          i += 3;
          continue;
        }
      }
    }
    out += source[i];
    i++;
  }
  return out;
}

function shouldInspectUri(rawUrl: string): boolean {
  const lower = rawUrl.toLowerCase();
  if (lower.startsWith("http://") || lower.startsWith("https://")) return true;
  if (lower.startsWith("mailto:") || lower.startsWith("tel:")) {
    return rawUrl.includes("%") || rawUrl.includes("?");
  }
  return false;
}

function findUrlSpans(input: string): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = [];

  // Markdown links: ](https?://... | mailto:... | tel:...) with balanced parens
  let pos = 0;
  while (pos < input.length) {
    const marker = input.indexOf("](", pos);
    if (marker === -1) break;
    const urlStart = marker + 2;
    const tail = input.slice(urlStart, urlStart + 8).toLowerCase();
    if (
      tail.startsWith("http://") ||
      tail.startsWith("https://") ||
      tail.startsWith("mailto:") ||
      tail.startsWith("tel:")
    ) {
      let depth = 1;
      let i = urlStart;
      while (i < input.length && depth > 0) {
        const ch = input[i];
        if (ch === "(") depth++;
        else if (ch === ")") depth--;
        if (depth === 0) break;
        if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") break;
        i++;
      }
      if (i > urlStart) {
        const raw = input.slice(urlStart, i);
        if (shouldInspectUri(raw)) {
          spans.push({ start: urlStart, end: i });
        }
      }
      pos = i + 1;
    } else {
      pos = urlStart;
    }
  }

  // Bare URLs and encoded/query mailto:/tel: URIs (not overlapping captured Markdown targets)
  BARE_URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BARE_URL_RE.exec(input)) !== null) {
    const start = m.index;
    let end = start + m[0].length;
    while (end > start && ".,;:!?".indexOf(input[end - 1]) !== -1) {
      end--;
    }
    if (end <= start) continue;
    const raw = input.slice(start, end);
    if (!shouldInspectUri(raw)) continue;
    let insideMd = false;
    for (let k = 0; k < spans.length; k++) {
      if (start >= spans[k].start && start < spans[k].end) {
        insideMd = true;
        break;
      }
    }
    if (!insideMd) {
      spans.push({ start, end });
    }
  }

  return spans;
}

export function anonymizeText(
  input: string,
  profile: AnonymizerProfileV1,
): AnonymizeResult {
  if (!input) {
    return { text: "", spans: [], count: 0 };
  }

  const candidates = collectNonUrlCandidates(input, profile);

  // Smart URL scrubbing: evaluate auth tokens (including 1-level nested redirects and #fragments)
  // plus percent-decoded URL copies preserving literal '+' (subaddresses, +CC phones) and '+' -> ' '.
  const urlSpans = findUrlSpans(input);
  for (let i = 0; i < urlSpans.length; i++) {
    const us = urlSpans[i];
    const rawUrl = input.slice(us.start, us.end);
    let shouldScrub = urlContainsAuthToken(rawUrl);
    if (!shouldScrub) {
      const decodedPreservePlus = safeDecodeUrlCopy(rawUrl, false);
      if (collectNonUrlCandidates(decodedPreservePlus, profile).length > 0) {
        shouldScrub = true;
      }
      if (!shouldScrub && rawUrl.indexOf("+") !== -1) {
        const decodedPlusSpace = safeDecodeUrlCopy(rawUrl, true);
        if (collectNonUrlCandidates(decodedPlusSpace, profile).length > 0) {
          shouldScrub = true;
        }
      }
    }
    if (shouldScrub) {
      candidates.push({
        start: us.start,
        end: us.end,
        placeholder: "[REDACTED_URL]",
        category: "redacted_url",
        priority: 2,
      });
    }
  }

  if (candidates.length === 0) {
    return { text: input, spans: [], count: 0 };
  }

  // Priority-first overlap resolution: priority DESC, length DESC, start ASC.
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: CandidateSpan[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    let overlaps = false;
    for (let j = 0; j < accepted.length; j++) {
      const a = accepted[j];
      if (!(c.end <= a.start || c.start >= a.end)) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) accepted.push(c);
  }

  accepted.sort((a, b) => a.start - b.start);

  let text = "";
  let cursor = 0;
  const spans: RedactionSpan[] = [];
  for (let i = 0; i < accepted.length; i++) {
    const c = accepted[i];
    text += input.slice(cursor, c.start) + c.placeholder;
    cursor = c.end;
    spans.push({
      start: c.start,
      end: c.end,
      placeholder: c.placeholder,
      category: c.category,
    });
  }
  text += input.slice(cursor);

  return { text, spans, count: spans.length };
}
