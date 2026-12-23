import { LIMITS } from "../config";
import type { Collection } from "../types";

export type RouteErrorCode =
  | "invalid_recipient"
  | "unknown_collection"
  | "invalid_tag"
  | "too_many_tags";

export type RouteResult =
  | { ok: true; collection: Collection; tags: string[] }
  | { ok: false; errorCode: RouteErrorCode };

const TAG_RE = /^[a-z0-9-]{1,32}$/;

/**
 * Route an envelope recipient address to a collection and validated tags
 * (docs/ARCHITECTURE.md §3).
 */
export function routeRecipient(envelopeTo: string): RouteResult {
  if (!envelopeTo || /\s/.test(envelopeTo)) {
    return { ok: false, errorCode: "invalid_recipient" };
  }

  const atParts = envelopeTo.split("@");
  if (atParts.length !== 2) {
    return { ok: false, errorCode: "invalid_recipient" };
  }

  const [local, domain] = atParts;
  if (!local || !domain) {
    return { ok: false, errorCode: "invalid_recipient" };
  }

  const segments = local.split("+");
  const collectionRaw = segments[0].toLowerCase();
  if (collectionRaw !== "inbox" && collectionRaw !== "vault") {
    return { ok: false, errorCode: "unknown_collection" };
  }

  const seen = new Set<string>();
  const tags: string[] = [];
  for (let i = 1; i < segments.length; i++) {
    const tag = segments[i].toLowerCase();
    if (!TAG_RE.test(tag)) {
      return { ok: false, errorCode: "invalid_tag" };
    }
    if (!seen.has(tag)) {
      seen.add(tag);
      tags.push(tag);
    }
  }

  if (tags.length > LIMITS.MAX_TAGS) {
    return { ok: false, errorCode: "too_many_tags" };
  }

  return { ok: true, collection: collectionRaw, tags };
}
