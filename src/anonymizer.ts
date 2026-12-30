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

export interface AnonymizerGlobalRules {
  redactAllEmails: boolean;
  redactAllPhones: boolean;
  redactAllBankAccounts: boolean;
}

export interface AnonymizerProfileV1 {
  v: 1;
  owner: AnonymizerOwnerConfig;
  globalRules: AnonymizerGlobalRules;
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

export interface AnonymizerContext {
  nextIndex: Record<string, number>;
  assigned: Record<string, string>;
}

export type ProfileValidationResult =
  | { ok: true; profile: AnonymizerProfileV1 }
  | { ok: false; error: string };

interface CandidateSpan {
  start: number;
  end: number;
  placeholder: string | null;
  prefix: string;
  key: string;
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
  RECOMMENDED_MIN_STEM_CHARS: 4,
  MAX_PROFILE_JSON_BYTES: 32 * 1024,
  CUSTOM_LABEL_RE: /^[A-Z0-9_]{1,24}$/,
} as const;

const ROOT_KEYS = ["v", "owner", "globalRules"];
const OWNER_KEYS = ["names", "emails", "phones", "addresses", "bankAccounts", "custom"];
const GLOBAL_KEYS = ["redactAllEmails", "redactAllPhones", "redactAllBankAccounts"];
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const EMAIL_ENTRY_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LETTER_RE = /\p{L}/u;
const WORD_CHAR_RE = /[\p{L}\p{N}_]/u;
const COMBINING_MARK_RE = /\p{M}+/gu;
const SEPARATOR_CHARS = new Set([" ", "\t", "\n", "\r", "\u00a0", "\u202f", ","]);
const PHONE_SEP_CHARS = new Set([" ", "-", ".", "(", ")", "\u00a0", "\u202f"]);
const BANK_SEP_CHARS = new Set([" ", "-", "\u00a0", "\u202f"]);

const CZ_DOMESTIC_RE = /^(?:(\d{1,6})-)?(\d{2,10})\/(\d{4})$/;
const CZ_SK_IBAN_RE = /^(CZ|SK)\d{2}(\d{4})(\d{6})(\d{10})$/;
const PL_IBAN_RE = /^PL(\d{26})$/;
const PL_NRB_RE = /^\d{26}$/;

const CARD_RE = /(?<![A-Za-z0-9])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9])/g;
const RC_SLASHED_RE =
  /(?<![0-9/])(\d{2})(0[1-9]|1[0-2]|2[1-9]|3[0-2]|5[1-9]|6[0-2]|7[1-9]|8[0-2])(0[1-9]|[12]\d|3[01])\/(\d{3,4})(?![0-9/])/g;
const PESEL_RE = /(?<![A-Za-z0-9])(\d{11})(?![A-Za-z0-9])/g;
const JWT_RE =
  /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g;
const SECRET_PREFIX_RE =
  /(?<![A-Za-z0-9_-])((?:sk_live_|sk_test_|sk-|ghp_|gho_|glpat-|xoxb-|xoxp-|AIza|AKIA|npm_)[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g;
const GLOBAL_EMAIL_RE =
  /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})(?![A-Za-z0-9.-])/g;
const GLOBAL_PHONE_RE =
  /(?<![0-9])((?:\+|00)\d{1,3}[ .\-()]?(?:\d[ .\-()]{0,2}){7,14}\d|\d{2,4}[ .\-()]\d{2,4}[ .\-()]\d{2,4}(?:[ .\-()]\d{2,4})?)(?![0-9])/g;
const GLOBAL_IBAN_RE =
  /(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30})(?![A-Za-z0-9])/gi;
const GLOBAL_CZ_SK_BANK_RE =
  /(?<![A-Za-z0-9/])((?:\d{1,6}-)?\d{2,10}\/\d{4})(?![A-Za-z0-9/])/g;
const GLOBAL_PL_NRB_RE =
  /(?<![A-Za-z0-9])(\d{2}(?:[ -]?\d{4}){6})(?![A-Za-z0-9])/g;
const BARE_URL_RE = /https?:\/\/[^\s<>)"']+/gi;
const FATAL_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const EXPLICIT_AUTH_URL_PARAMS = new Set([
  "otptoken",
  "otp_token",
  "otp",
  "midtoken",
  "mid_token",
  "midsig",
  "mid_sig",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "id_token",
  "idtoken",
  "auth_token",
  "authtoken",
  "login_token",
  "logintoken",
  "magic_token",
  "magictoken",
  "reset_token",
  "resettoken",
  "verify_token",
  "verifytoken",
  "session_token",
  "sessiontoken",
  "session_id",
  "sessionid",
  "api_key",
  "apikey",
  "x-api-key",
  "client_secret",
  "clientsecret",
  "private_key",
  "privatekey",
  "password",
  "passwd",
  "passcode",
  "x-amz-signature",
  "x-amz-security-token",
  "x-amz-credential",
  "x-goog-signature",
  "x-goog-credential",
  "jwt",
  "bearer",
]);

const BROAD_AUTH_URL_PARAMS = new Set([
  "token",
  "tok",
  "auth",
  "sig",
  "signature",
  "secret",
  "key",
  "ticket",
  "nonce",
  "hmac",
  "code",
]);

const OPAQUE_TOKEN_VAL_RE = /^[A-Za-z0-9._~+/=-]+$/;

function urlContainsAuthToken(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
    const key = rawKey.toLowerCase();
    const val = rawVal.trim();
    if (val.length < 8) continue;
    if (EXPLICIT_AUTH_URL_PARAMS.has(key)) return true;
    if (
      BROAD_AUTH_URL_PARAMS.has(key) &&
      val.length >= 16 &&
      OPAQUE_TOKEN_VAL_RE.test(val)
    ) {
      if (val.length >= 24 || (/[A-Za-z]/.test(val) && /\d/.test(val))) {
        return true;
      }
    }
  }
  return false;
}

const PESEL_WEIGHTS = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];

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
    globalRules: {
      redactAllEmails: false,
      redactAllPhones: false,
      redactAllBankAccounts: false,
    },
  };
}

export function createAnonymizerContext(): AnonymizerContext {
  return {
    nextIndex: Object.create(null) as Record<string, number>,
    assigned: Object.create(null) as Record<string, string>,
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

export function foldChar(ch: string): string {
  if (ch === "\u0142" || ch === "\u0141") return "l";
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
    for (let j = 0; j < f.length; j++) {
      startMap.push(i);
      endMap.push(i + len);
    }
    folded += f;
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

const TWO_DIGIT_E164_CCS = new Set([
  "20", "27", "30", "31", "32", "33", "34", "36", "39",
  "40", "41", "43", "44", "45", "46", "47", "48", "49",
  "51", "52", "53", "54", "55", "56", "57", "58",
  "60", "61", "62", "63", "64", "65", "66",
  "81", "82", "84", "86",
  "90", "91", "92", "93", "94", "95", "98",
]);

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

function mod97(numStr: string): number {
  let rem = 0;
  for (let i = 0; i < numStr.length; i++) {
    const code = numStr.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      rem = (rem * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      rem = (rem * 100 + val) % 97;
    } else {
      return -1;
    }
  }
  return rem;
}

function isValidIbanMod97(compactUpper: string): boolean {
  if (compactUpper.length < 15 || compactUpper.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compactUpper)) return false;
  const rearranged = compactUpper.slice(4) + compactUpper.slice(0, 4);
  return mod97(rearranged) === 1;
}

function computeIbanCheckDigits(countryCode: string, bban: string): string {
  const rem = mod97(bban + countryCode + "00");
  const check = 98 - rem;
  return check < 10 ? "0" + String(check) : String(check);
}

function stripLeadingZerosKeepOne(s: string): string {
  const stripped = s.replace(/^0+/, "");
  return stripped.length > 0 ? stripped : "0";
}

function expandBankTwins(rawEntry: string): string[] {
  const compact = rawEntry.replace(/[\s\-\u00a0\u202f]/g, "").toUpperCase();
  const out = new Set<string>();
  if (compact.length >= 6) {
    out.add(compact);
  }

  const domMatch = CZ_DOMESTIC_RE.exec(rawEntry.replace(/[\s\u00a0\u202f]/g, ""));
  if (domMatch) {
    const prefix = domMatch[1] ?? "";
    const account = domMatch[2];
    const bankCode = domMatch[3];
    const paddedPrefix = prefix.padStart(6, "0");
    const paddedAccount = account.padStart(10, "0");
    const bban = bankCode + paddedPrefix + paddedAccount;
    const checkCz = computeIbanCheckDigits("CZ", bban);
    const checkSk = computeIbanCheckDigits("SK", bban);
    out.add(`CZ${checkCz}${bban}`);
    out.add(`SK${checkSk}${bban}`);
    const cleanPrefix = prefix.replace(/^0+/, "");
    const cleanAccount = stripLeadingZerosKeepOne(account);
    // Emit needles WITHOUT '-' because addBankTwinMatches strips BANK_SEP_CHARS (including '-') from input.
    if (cleanPrefix) {
      out.add(`${cleanPrefix}${cleanAccount}/${bankCode}`);
      out.add(`${cleanPrefix}${paddedAccount}/${bankCode}`);
      out.add(`${paddedPrefix}${paddedAccount}/${bankCode}`);
    } else {
      out.add(`${cleanAccount}/${bankCode}`);
      out.add(`${paddedAccount}/${bankCode}`);
      out.add(`000000${paddedAccount}/${bankCode}`);
    }
    return [...out];
  }

  const ibanCzSk = CZ_SK_IBAN_RE.exec(compact);
  if (ibanCzSk && isValidIbanMod97(compact)) {
    const bankCode = ibanCzSk[2];
    const prefix = ibanCzSk[3];
    const account = ibanCzSk[4];
    const cleanPrefix = prefix.replace(/^0+/, "");
    const cleanAccount = stripLeadingZerosKeepOne(account);
    // Emit needles WITHOUT '-' because addBankTwinMatches strips BANK_SEP_CHARS (including '-') from input.
    if (cleanPrefix) {
      out.add(`${cleanPrefix}${cleanAccount}/${bankCode}`);
      out.add(`${cleanPrefix}${account}/${bankCode}`);
      out.add(`${prefix}${account}/${bankCode}`);
    } else {
      out.add(`${cleanAccount}/${bankCode}`);
      out.add(`${account}/${bankCode}`);
      out.add(`000000${account}/${bankCode}`);
    }
    return [...out];
  }

  const plIban = PL_IBAN_RE.exec(compact);
  if (plIban && isValidIbanMod97(compact)) {
    out.add(plIban[1]);
    return [...out];
  }

  if (PL_NRB_RE.test(compact) && isValidIbanMod97(`PL${compact}`)) {
    out.add(`PL${compact}`);
  }

  return [...out];
}

function luhnCheck(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidCardNetwork(digits: string): boolean {
  const len = digits.length;
  if (/^4/.test(digits)) return len === 13 || len === 16 || len === 19;
  if (/^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)/.test(digits)) {
    return len === 16;
  }
  if (/^3[47]/.test(digits)) return len === 15;
  if (/^(?:6011|65|64[4-9])/.test(digits)) return len === 16 || len === 19;
  if (/^(?:30[0-5]|36|3[89])/.test(digits)) return len === 14 || len === 16;
  if (/^35(?:2[89]|[3-8]\d)/.test(digits)) return len === 16 || len === 19;
  if (/^62/.test(digits)) return len >= 16 && len <= 19;
  if (/^(?:5018|5020|5038|5893|6304|6759|676[1-3])/.test(digits)) {
    return len >= 16 && len <= 19;
  }
  return false;
}

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

function isValidRodneCislo(yyStr: string, mmStr: string, ddStr: string, suffix: string): boolean {
  const yy = Number(yyStr);
  let mm = Number(mmStr);
  const dd = Number(ddStr);

  if (mm > 70) mm -= 70;
  else if (mm > 50) mm -= 50;
  else if (mm > 20) mm -= 20;

  if (suffix.length === 3) {
    if (yy >= 54) return false;
    return isValidCalendarDate(1900 + yy, mm, dd);
  }
  if (suffix.length === 4) {
    const fullYear = yy >= 54 ? 1900 + yy : 2000 + yy;
    if (!isValidCalendarDate(fullYear, mm, dd)) return false;
    const first9 = Number(yyStr + mmStr + ddStr + suffix.slice(0, 3));
    const check = Number(suffix[3]);
    const rem = first9 % 11;
    return rem === 10 ? check === 0 : rem === check;
  }
  return false;
}

function isValidPesel(digits: string): boolean {
  if (digits.length !== 11) return false;
  const yy = Number(digits.slice(0, 2));
  const rawMm = Number(digits.slice(2, 4));
  const dd = Number(digits.slice(4, 6));

  let year: number;
  let month: number;
  if (rawMm >= 1 && rawMm <= 12) {
    year = 1900 + yy;
    month = rawMm;
  } else if (rawMm >= 21 && rawMm <= 32) {
    year = 2000 + yy;
    month = rawMm - 20;
  } else {
    return false;
  }

  if (!isValidCalendarDate(year, month, dd)) return false;

  let sum = 0;
  for (let i = 0; i < 10; i++) {
    sum += (digits.charCodeAt(i) - 48) * PESEL_WEIGHTS[i];
  }
  const expected = (10 - (sum % 10)) % 10;
  return expected === digits.charCodeAt(10) - 48;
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
  if (!isPlainObj(raw.globalRules) || !hasOnlyKeys(raw.globalRules, GLOBAL_KEYS)) {
    return { ok: false, error: "Invalid globalRules section in profile" };
  }

  const gr = raw.globalRules;
  if (
    typeof gr.redactAllEmails !== "boolean" ||
    typeof gr.redactAllPhones !== "boolean" ||
    typeof gr.redactAllBankAccounts !== "boolean"
  ) {
    return { ok: false, error: "globalRules flags must be booleans" };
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
    globalRules: {
      redactAllEmails: gr.redactAllEmails,
      redactAllPhones: gr.redactAllPhones,
      redactAllBankAccounts: gr.redactAllBankAccounts,
    },
  };

  const jsonBytes = new TextEncoder().encode(JSON.stringify(profile)).byteLength;
  if (jsonBytes > ANONYMIZER_LIMITS.MAX_PROFILE_JSON_BYTES) {
    return { ok: false, error: "Profile JSON exceeds 32 KB limit" };
  }

  return { ok: true, profile };
}

export function findShortWildcardStems(profile: AnonymizerProfileV1): string[] {
  const short: string[] = [];
  const seen = new Set<string>();
  const scan = (entry: string): void => {
    const parts = entry.split(/[\s,]+/).filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (part.endsWith("*")) {
        const stem = part.slice(0, -1);
        if (
          stem.length >= ANONYMIZER_LIMITS.MIN_WILDCARD_STEM_CHARS &&
          stem.length < ANONYMIZER_LIMITS.RECOMMENDED_MIN_STEM_CHARS &&
          !seen.has(part)
        ) {
          seen.add(part);
          short.push(part);
        }
      }
    }
  };
  for (let i = 0; i < profile.owner.names.length; i++) scan(profile.owner.names[i]);
  for (let i = 0; i < profile.owner.addresses.length; i++) scan(profile.owner.addresses[i]);
  for (let i = 0; i < profile.owner.custom.length; i++) scan(profile.owner.custom[i].pattern);
  return short;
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
    globalRules: {
      redactAllEmails: base.globalRules.redactAllEmails,
      redactAllPhones: base.globalRules.redactAllPhones,
      redactAllBankAccounts: base.globalRules.redactAllBankAccounts,
    },
  };
}

function addStemMatches(
  foldedObj: FoldedText,
  input: string,
  pattern: string,
  out: CandidateSpan[],
  spec: { placeholder: string | null; prefix: string; category: string; priority: number },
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
      prefix: spec.prefix,
      key: `${spec.category}:${foldSimple(input.slice(origStart, origEnd))}`,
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
        prefix: "OWNER_EMAIL",
        key: "owner_email",
        category: "owner_email",
        priority: 3,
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
      prefix: "OWNER_PHONE",
      key: "owner_phone",
      category: "owner_phone",
      priority: 3,
    });
  }
}

function addBankTwinMatches(input: string, rawAccount: string, out: CandidateSpan[]): void {
  const twins = expandBankTwins(rawAccount);
  if (twins.length === 0) return;

  const upperChars: string[] = [];
  const origPositions: number[] = [];
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (BANK_SEP_CHARS.has(ch)) continue;
    upperChars.push(ch.toUpperCase());
    origPositions.push(i);
  }
  const compactInput = upperChars.join("");

  for (let t = 0; t < twins.length; t++) {
    const needle = twins[t];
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
        prefix: "OWNER_IBAN",
        key: "owner_iban",
        category: "owner_iban",
        priority: 3,
      });
    }
  }
}

function collectNonUrlCandidates(
  input: string,
  profile: AnonymizerProfileV1,
  extraTerms: string[],
): CandidateSpan[] {
  const out: CandidateSpan[] = [];
  const foldedObj = foldWithOffsets(input);

  // Priority 3: Owner dictionary
  for (let i = 0; i < profile.owner.names.length; i++) {
    addStemMatches(foldedObj, input, profile.owner.names[i], out, {
      placeholder: "[OWNER_NAME]",
      prefix: "OWNER_NAME",
      category: "owner_name",
      priority: 3,
    });
  }
  for (let i = 0; i < profile.owner.addresses.length; i++) {
    addStemMatches(foldedObj, input, profile.owner.addresses[i], out, {
      placeholder: "[OWNER_ADDRESS]",
      prefix: "OWNER_ADDRESS",
      category: "owner_address",
      priority: 3,
    });
  }
  for (let i = 0; i < profile.owner.custom.length; i++) {
    const rule = profile.owner.custom[i];
    const label = rule.label.trim().toUpperCase();
    addStemMatches(foldedObj, input, rule.pattern, out, {
      placeholder: `[OWNER_${label}]`,
      prefix: `OWNER_${label}`,
      category: `owner_${label.toLowerCase()}`,
      priority: 3,
    });
  }
  for (let i = 0; i < profile.owner.emails.length; i++) {
    addEmailMatches(input, profile.owner.emails[i], out);
  }
  for (let i = 0; i < profile.owner.phones.length; i++) {
    addPhoneMatches(input, profile.owner.phones[i], out);
  }
  for (let i = 0; i < profile.owner.bankAccounts.length; i++) {
    addBankTwinMatches(input, profile.owner.bankAccounts[i], out);
  }

  // Priority 2: Ad-hoc extra terms (/approve/:id only)
  for (let i = 0; i < extraTerms.length; i++) {
    const term = extraTerms[i].trim();
    if (term.length < ANONYMIZER_LIMITS.MIN_LITERAL_CHARS) continue;
    addStemMatches(foldedObj, input, term, out, {
      placeholder: null,
      prefix: "REDACTED",
      category: "adhoc",
      priority: 2,
    });
  }

  // Priority 1: Always-on strict universal detectors
  CARD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CARD_RE.exec(input)) !== null) {
    const raw = m[1];
    const digits = raw.replace(/\D/g, "");
    if (isValidCardNetwork(digits) && luhnCheck(digits)) {
      out.push({
        start: m.index,
        end: m.index + raw.length,
        placeholder: null,
        prefix: "CARD",
        key: `card:${digits}`,
        category: "card",
        priority: 1,
      });
    }
  }

  RC_SLASHED_RE.lastIndex = 0;
  while ((m = RC_SLASHED_RE.exec(input)) !== null) {
    if (isValidRodneCislo(m[1], m[2], m[3], m[4])) {
      const full = m[0];
      out.push({
        start: m.index,
        end: m.index + full.length,
        placeholder: null,
        prefix: "PERSONAL_ID",
        key: `rc:${full}`,
        category: "personal_id",
        priority: 1,
      });
    }
  }

  PESEL_RE.lastIndex = 0;
  while ((m = PESEL_RE.exec(input)) !== null) {
    const digits = m[1];
    if (isValidPesel(digits)) {
      out.push({
        start: m.index,
        end: m.index + digits.length,
        placeholder: null,
        prefix: "PERSONAL_ID",
        key: `pesel:${digits}`,
        category: "personal_id",
        priority: 1,
      });
    }
  }

  JWT_RE.lastIndex = 0;
  while ((m = JWT_RE.exec(input)) !== null) {
    const tok = m[1];
    out.push({
      start: m.index,
      end: m.index + tok.length,
      placeholder: null,
      prefix: "SECRET",
      key: `secret:${tok}`,
      category: "secret",
      priority: 1,
    });
  }

  SECRET_PREFIX_RE.lastIndex = 0;
  while ((m = SECRET_PREFIX_RE.exec(input)) !== null) {
    const tok = m[1];
    out.push({
      start: m.index,
      end: m.index + tok.length,
      placeholder: null,
      prefix: "SECRET",
      key: `secret:${tok}`,
      category: "secret",
      priority: 1,
    });
  }

  // Priority 0: Optional global rules (default OFF)
  if (profile.globalRules.redactAllEmails) {
    GLOBAL_EMAIL_RE.lastIndex = 0;
    while ((m = GLOBAL_EMAIL_RE.exec(input)) !== null) {
      const val = m[1];
      out.push({
        start: m.index,
        end: m.index + val.length,
        placeholder: null,
        prefix: "EMAIL",
        key: `email:${val.toLowerCase()}`,
        category: "email",
        priority: 0,
      });
    }
  }

  if (profile.globalRules.redactAllPhones) {
    GLOBAL_PHONE_RE.lastIndex = 0;
    while ((m = GLOBAL_PHONE_RE.exec(input)) !== null) {
      const val = m[1];
      const digits = val.replace(/\D/g, "");
      if (digits.length >= 9 && digits.length <= 15) {
        out.push({
          start: m.index,
          end: m.index + val.length,
          placeholder: null,
          prefix: "PHONE",
          key: `phone:${digits}`,
          category: "phone",
          priority: 0,
        });
      }
    }
  }

  if (profile.globalRules.redactAllBankAccounts) {
    GLOBAL_IBAN_RE.lastIndex = 0;
    while ((m = GLOBAL_IBAN_RE.exec(input)) !== null) {
      const val = m[1];
      const compact = val.replace(/[ -]/g, "").toUpperCase();
      if (isValidIbanMod97(compact)) {
        out.push({
          start: m.index,
          end: m.index + val.length,
          placeholder: null,
          prefix: "IBAN",
          key: `iban:${compact}`,
          category: "iban",
          priority: 0,
        });
      }
    }

    GLOBAL_CZ_SK_BANK_RE.lastIndex = 0;
    while ((m = GLOBAL_CZ_SK_BANK_RE.exec(input)) !== null) {
      const val = m[1];
      out.push({
        start: m.index,
        end: m.index + val.length,
        placeholder: null,
        prefix: "BANK_ACCOUNT",
        key: `bank:${val}`,
        category: "bank_account",
        priority: 0,
      });
    }

    GLOBAL_PL_NRB_RE.lastIndex = 0;
    while ((m = GLOBAL_PL_NRB_RE.exec(input)) !== null) {
      const val = m[1];
      const digits = val.replace(/[ -]/g, "");
      if (digits.length === 26 && isValidIbanMod97(`PL${digits}`)) {
        out.push({
          start: m.index,
          end: m.index + val.length,
          placeholder: null,
          prefix: "BANK_ACCOUNT",
          key: `bank:PL${digits}`,
          category: "bank_account",
          priority: 0,
        });
      }
    }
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

function findUrlSpans(input: string): Array<{ start: number; end: number }> {
  const spans: Array<{ start: number; end: number }> = [];

  // Markdown links: ](https?://...) with balanced parens
  let pos = 0;
  while (pos < input.length) {
    const marker = input.indexOf("](", pos);
    if (marker === -1) break;
    const urlStart = marker + 2;
    if (
      input.startsWith("http://", urlStart) ||
      input.startsWith("https://", urlStart) ||
      input.startsWith("HTTP://", urlStart) ||
      input.startsWith("HTTPS://", urlStart)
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
        spans.push({ start: urlStart, end: i });
      }
      pos = i + 1;
    } else {
      pos = urlStart;
    }
  }

  // Bare URLs (not overlapping already-captured Markdown link targets)
  BARE_URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BARE_URL_RE.exec(input)) !== null) {
    const start = m.index;
    let end = start + m[0].length;
    while (end > start && ".,;:!?".indexOf(input[end - 1]) !== -1) {
      end--;
    }
    if (end <= start) continue;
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

function resolvePlaceholder(
  cand: CandidateSpan,
  ctx: AnonymizerContext,
): string {
  if (cand.placeholder !== null) return cand.placeholder;
  const existing = ctx.assigned[cand.key];
  if (existing) return existing;
  const next = (ctx.nextIndex[cand.prefix] ?? 0) + 1;
  ctx.nextIndex[cand.prefix] = next;
  const ph = `[${cand.prefix}_${next}]`;
  ctx.assigned[cand.key] = ph;
  return ph;
}

export function anonymizeText(
  input: string,
  profile: AnonymizerProfileV1,
  ctx?: AnonymizerContext,
  extraTerms?: string[],
): AnonymizeResult {
  if (!input) {
    return { text: "", spans: [], count: 0 };
  }
  const activeCtx = ctx ?? createAnonymizerContext();
  const safeExtra = Array.isArray(extraTerms) ? extraTerms : [];

  const candidates = collectNonUrlCandidates(input, profile, safeExtra);

  // Smart URL scrubbing: evaluate percent-decoded URL both preserving literal '+'
  // (catches +subaddress emails and +CC phones) and mapping '+' -> ' ' (catches form-encoded names).
  const urlSpans = findUrlSpans(input);
  for (let i = 0; i < urlSpans.length; i++) {
    const us = urlSpans[i];
    const rawUrl = input.slice(us.start, us.end);
    let shouldScrub = urlContainsAuthToken(rawUrl);
    if (!shouldScrub) {
      const decodedPreservePlus = safeDecodeUrlCopy(rawUrl, false);
      let urlHits = collectNonUrlCandidates(decodedPreservePlus, profile, safeExtra);
      for (let j = 0; j < urlHits.length; j++) {
        if (urlHits[j].priority >= 1) {
          shouldScrub = true;
          break;
        }
      }
      if (!shouldScrub && rawUrl.indexOf("+") !== -1) {
        const decodedPlusSpace = safeDecodeUrlCopy(rawUrl, true);
        urlHits = collectNonUrlCandidates(decodedPlusSpace, profile, safeExtra);
        for (let j = 0; j < urlHits.length; j++) {
          if (urlHits[j].priority >= 1) {
            shouldScrub = true;
            break;
          }
        }
      }
    }
    if (shouldScrub) {
      candidates.push({
        start: us.start,
        end: us.end,
        placeholder: "[REDACTED_URL]",
        prefix: "REDACTED_URL",
        key: "redacted_url",
        category: "redacted_url",
        priority: 3,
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

  // Emit strictly left-to-right so numbered placeholders increment naturally.
  accepted.sort((a, b) => a.start - b.start);

  let text = "";
  let cursor = 0;
  const spans: RedactionSpan[] = [];
  for (let i = 0; i < accepted.length; i++) {
    const c = accepted[i];
    const placeholder = resolvePlaceholder(c, activeCtx);
    text += input.slice(cursor, c.start) + placeholder;
    cursor = c.end;
    spans.push({
      start: c.start,
      end: c.end,
      placeholder,
      category: c.category,
    });
  }
  text += input.slice(cursor);

  return { text, spans, count: spans.length };
}
