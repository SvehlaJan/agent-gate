import {
  type AnonymizerProfileV1,
  anonymizeText,
  buildEffectiveProfile,
  createAnonymizerContext,
  createEmptyProfile,
  foldSimple,
  foldWithOffsets,
  validateAnonymizerProfile,
} from "./anonymizer";
import { LIMITS } from "./config";
import { importAesKey, openAnonymizerProfile, openInboxBody } from "./crypto";
import type { GateDO } from "./gate-do";
import { stripHtmlToText } from "./ingest/forward";
import { selectEmailBodyMarkdown } from "./ingest/markdown";
import type {
  AppConfig,
  CanonicalAttachment,
  CanonicalItem,
  InboxBodyPreview,
  InboxCandidateRow,
  ItemContent,
  ItemKind,
  MarkdownStatus,
  SealedBodyEnvelope,
  SealedInboxBodyRow,
} from "./types";

const HTML_STUB_MIN_TRIMMED_CHARS = 200;

export interface LoadedAnonymizerProfile {
  profile: AnonymizerProfileV1;
  effectiveProfile: AnonymizerProfileV1;
  configured: boolean;
}

export async function loadAnonymizerProfile(
  doStub: DurableObjectStub<GateDO>,
  config: AppConfig,
  existingInboxKey?: CryptoKey,
): Promise<LoadedAnonymizerProfile> {
  const envelope = await doStub.getAnonymizerProfileEnvelope();
  if (!envelope) {
    const empty = createEmptyProfile();
    return {
      profile: empty,
      effectiveProfile: buildEffectiveProfile(empty, config.allowedSenders),
      configured: false,
    };
  }
  const key =
    existingInboxKey ?? (await importAesKey(config.inboxKeyBytes, ["decrypt"]));
  const rawJson = await openAnonymizerProfile(key, envelope);
  const parsed: unknown = JSON.parse(rawJson);
  const validated = validateAnonymizerProfile(parsed);
  if (!validated.ok) {
    throw new Error(validated.error);
  }
  return {
    profile: validated.profile,
    effectiveProfile: buildEffectiveProfile(
      validated.profile,
      config.allowedSenders,
    ),
    configured: true,
  };
}

export function resolveRawSender(
  forwardedFrom: string | null | undefined,
  from: string | null | undefined,
): string | null {
  const candidate = (forwardedFrom || from || "").trim();
  return candidate.length > 0 ? candidate : null;
}

export function resolvePrimaryMarkdown(content: ItemContent): {
  markdown: string | null;
  markdownStatus?: MarkdownStatus;
  markdownTruncated: boolean;
} {
  const kind: ItemKind = content.kind ?? "email";
  if (kind === "document") {
    return {
      markdown: content.markdown ?? null,
      markdownStatus: content.markdown_status,
      markdownTruncated: Boolean(content.markdown_truncated),
    };
  }

  if (typeof content.markdown === "string") {
    return {
      markdown: content.markdown,
      markdownStatus: content.markdown_status,
      markdownTruncated: Boolean(content.markdown_truncated),
    };
  }

  if (!content.text && !content.html) {
    return {
      markdown: "",
      markdownStatus: content.markdown_status,
      markdownTruncated: Boolean(content.markdown_truncated),
    };
  }

  return {
    markdown: selectEmailBodyMarkdown(content.text, content.html),
    markdownStatus: content.markdown_status,
    markdownTruncated: Boolean(content.markdown_truncated),
  };
}

export function anonymizeSearchCandidate(
  row: InboxCandidateRow,
  effectiveProfile: AnonymizerProfileV1,
): { item: CanonicalItem; redactionCount: number } {
  const ctx = createAnonymizerContext();
  let redactionCount = 0;
  const kind: ItemKind = row.metadata.kind ?? "email";
  const rawSender = resolveRawSender(
    row.metadata.forwarded_from,
    row.metadata.from,
  );

  let sender: string | null = null;
  if (rawSender !== null) {
    const res = anonymizeText(rawSender, effectiveProfile, ctx);
    sender = res.text;
    redactionCount += res.count;
  }

  const subjRes = anonymizeText(row.metadata.subject ?? "", effectiveProfile, ctx);
  redactionCount += subjRes.count;

  const attachments: CanonicalAttachment[] = (row.metadata.attachments ?? []).map(
    (att) => {
      const fnRes = anonymizeText(att.filename ?? "", effectiveProfile, ctx);
      redactionCount += fnRes.count;
      const out: CanonicalAttachment = {
        index: att.index,
        filename: fnRes.text,
        content_type: att.content_type,
        size: att.size,
      };
      if (att.markdown_status !== undefined) {
        out.markdown_status = att.markdown_status;
      }
      return out;
    },
  );

  const item: CanonicalItem = {
    id: row.id,
    kind,
    date: new Date(row.effective_date_ms).toISOString(),
    ingested_at: new Date(row.created_at).toISOString(),
    tags: row.tags,
    sender,
    subject: subjRes.text,
    attachments,
  };
  if (row.metadata.markdown_status !== undefined) {
    item.markdown_status = row.metadata.markdown_status;
  }

  return { item, redactionCount };
}

export function anonymizeFullItem(
  params: {
    sender: string | null;
    subject: string;
    markdown: string | null;
    attachments: CanonicalAttachment[];
  },
  effectiveProfile: AnonymizerProfileV1,
  extraTerms?: string[],
): {
  sender: string | null;
  subject: string;
  markdown: string | null;
  attachments: CanonicalAttachment[];
  redactionCount: number;
} {
  const ctx = createAnonymizerContext();
  let redactionCount = 0;

  let sender: string | null = null;
  if (params.sender !== null) {
    const r = anonymizeText(params.sender, effectiveProfile, ctx, extraTerms);
    sender = r.text;
    redactionCount += r.count;
  }

  const subjRes = anonymizeText(
    params.subject ?? "",
    effectiveProfile,
    ctx,
    extraTerms,
  );
  redactionCount += subjRes.count;

  let markdown: string | null = params.markdown;
  if (markdown !== null) {
    const mdRes = anonymizeText(markdown, effectiveProfile, ctx, extraTerms);
    markdown = mdRes.text;
    redactionCount += mdRes.count;
  }

  const attachments: CanonicalAttachment[] = params.attachments.map((att) => {
    const fnRes = anonymizeText(
      att.filename ?? "",
      effectiveProfile,
      ctx,
      extraTerms,
    );
    redactionCount += fnRes.count;
    const out: CanonicalAttachment = {
      ...att,
      filename: fnRes.text,
    };
    if (typeof att.markdown === "string") {
      const attMdRes = anonymizeText(
        att.markdown,
        effectiveProfile,
        ctx,
        extraTerms,
      );
      out.markdown = attMdRes.text;
      redactionCount += attMdRes.count;
    }
    return out;
  });

  return {
    sender,
    subject: subjRes.text,
    markdown,
    attachments,
    redactionCount,
  };
}

export async function buildDecryptedInboxPreview(
  row: SealedInboxBodyRow,
  inboxKey: CryptoKey,
): Promise<InboxBodyPreview> {
  const envelope = JSON.parse(row.body_json) as SealedBodyEnvelope;
  const contentJson = await openInboxBody(inboxKey, row.id, envelope);
  const content = JSON.parse(contentJson) as ItemContent;

  const effectiveForwardedDate =
    row.metadata && "forwarded_date" in row.metadata
      ? (row.metadata.forwarded_date ?? null)
      : (content.forwarded_date ?? null);

  const rawText = content.text ?? null;
  const rawHtml = content.html ?? null;
  const hasNonEmptyHtml = rawHtml !== null && rawHtml.trim().length > 0;
  const plainTrimmedLen = rawText !== null ? rawText.trim().length : 0;

  let previewText: string | null = rawText;
  let textSource: "plain" | "html_stripped" | "markdown" = "plain";
  if (
    content.markdown &&
    content.markdown.trim().length > 0 &&
    (content.kind === "document" || plainTrimmedLen < HTML_STUB_MIN_TRIMMED_CHARS)
  ) {
    previewText = content.markdown;
    textSource = "markdown";
  } else if (plainTrimmedLen < HTML_STUB_MIN_TRIMMED_CHARS && hasNonEmptyHtml) {
    previewText = stripHtmlToText(rawHtml!, LIMITS.HTML_PREVIEW_MAX_CHARS);
    textSource = "html_stripped";
  }

  return {
    id: row.id,
    collection: "inbox",
    kind: content.kind ?? "email",
    headers: content.headers,
    forwarded_from: content.forwarded_from,
    forwarded_date: effectiveForwardedDate,
    text: previewText,
    markdown: content.markdown ?? null,
    markdown_status: content.markdown_status,
    text_source: textSource,
    has_html: hasNonEmptyHtml,
    attachments: content.attachments.map(
      ({ index, filename, content_type, size, has_markdown, markdown_status }) => ({
        index,
        filename,
        content_type,
        size,
        has_markdown,
        markdown_status,
      }),
    ),
  };
}

export function findDiacriticInsensitiveMatch(
  haystack: string,
  needle: string,
): { start: number; end: number } | null {
  const foldedNeedle = foldSimple(needle);
  if (!foldedNeedle || !haystack) return null;
  const { folded, startMap, endMap } = foldWithOffsets(haystack);
  const idx = folded.indexOf(foldedNeedle);
  if (idx === -1) return null;
  const matchEndIdx = idx + foldedNeedle.length - 1;
  return {
    start: startMap[idx],
    end: endMap[matchEndIdx],
  };
}

export function extractMatchSnippet(
  text: string,
  start: number,
  end: number,
  maxChars: number = LIMITS.MATCH_SNIPPET_CHARS,
  label?: string,
): string {
  const prefixLabel = label ? `[${label}] ` : "";
  const innerBudget = Math.max(40, maxChars - prefixLabel.length);
  const matchLen = Math.max(0, end - start);
  const pad = Math.max(0, Math.floor((innerBudget - matchLen) / 2));

  let winStart = Math.max(0, start - pad);
  let winEnd = Math.min(text.length, end + pad);

  // Use unused space on either side if clamped at the start or end.
  const currentLen = winEnd - winStart;
  if (currentLen < innerBudget) {
    const extra = innerBudget - currentLen;
    if (winStart === 0) {
      winEnd = Math.min(text.length, winEnd + extra);
    } else if (winEnd === text.length) {
      winStart = Math.max(0, winStart - extra);
    }
  }

  let snippet = text.slice(winStart, winEnd).replace(/\s+/g, " ").trim();
  if (winStart > 0) snippet = "..." + snippet;
  if (winEnd < text.length) snippet = snippet + "...";
  if (snippet.length > innerBudget) {
    snippet = snippet.slice(0, Math.max(1, innerBudget - 3)).trimEnd() + "...";
  }
  return prefixLabel + snippet;
}
