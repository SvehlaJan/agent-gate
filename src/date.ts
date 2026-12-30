const MS_PER_DAY = 86_400_000;

const STRICT_ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:\d{2}))?$/;

/**
 * Strictly parses an ISO-8601 date or timestamp string, validating calendar dates
 * and time/offset ranges. Returns epoch ms or null if invalid.
 */
export function parseStrictIso8601(
  value: string,
  endOfDayIfDateOnly = false,
): number | null {
  const match = STRICT_ISO_RE.exec(value);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;

  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    return null;
  }

  const isDateOnly = match[4] === undefined;
  if (!isDateOnly) {
    const hour = Number(match[4]);
    const minute = Number(match[5]);
    const second = match[6] !== undefined ? Number(match[6]) : 0;
    const tz = match[8];
    if (hour > 23 || minute > 59 || second > 59) return null;
    if (tz && tz !== "Z") {
      const offHour = Number(tz.slice(1, 3));
      const offMin = Number(tz.slice(4, 6));
      if (offHour > 23 || offMin > 59) return null;
    }
  }

  const ts = Date.parse(value);
  if (!Number.isFinite(ts)) return null;
  return isDateOnly && endOfDayIfDateOnly ? ts + MS_PER_DAY - 1 : ts;
}

/**
 * Effective original date in epoch ms for inbox sorting/indexing:
 * `forwarded_date ?? date ?? created_at`.
 */
export function computeEffectiveDateMs(
  metadata: { forwarded_date?: string | null; date?: string } | null | undefined,
  createdAt: number,
): number {
  if (metadata?.forwarded_date) {
    const fwd = Date.parse(metadata.forwarded_date);
    if (Number.isFinite(fwd)) return fwd;
  }
  if (metadata?.date) {
    const d = Date.parse(metadata.date);
    if (Number.isFinite(d)) return d;
  }
  return createdAt;
}
