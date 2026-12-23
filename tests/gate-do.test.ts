import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { LIMITS } from "../src/config";
import {
  fromBase64Url,
  generateUuidV7,
  importAesKey,
  sealInboxBody,
  toBase64Url,
} from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import type {
  AttachmentDescriptor,
  Env,
  ItemContent,
  ItemMetadata,
  PutItemInput,
  SealedSummaryEnvelope,
} from "../src/types";

const typedEnv = env as Env;
let seq = 0;

function freshStub(prefix: string): DurableObjectStub<GateDO> {
  const id = typedEnv.GATE_DO.idFromName(`${prefix}-${Date.now()}-${++seq}`);
  return typedEnv.GATE_DO.get(id) as DurableObjectStub<GateDO>;
}

function decodeBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function getInboxKey(): Promise<CryptoKey> {
  return importAesKey(decodeBase64(typedEnv.INBOX_KEY), ["encrypt", "decrypt"]);
}

function makeMetadata(overrides: Partial<ItemMetadata> = {}): ItemMetadata {
  return {
    from: "owner@example.com",
    forwarded_from: "Billing <billing@vendor.example>",
    subject: "Monthly Invoice",
    date: "2026-12-01T10:00:00.000Z",
    attachments: [],
    ...overrides,
  };
}

function makeContent(
  overrides: Partial<ItemContent> = {},
): ItemContent {
  return {
    headers: {
      from: "owner@example.com",
      to: "gate+inbox@example.com",
      subject: "Monthly Invoice",
      date: "2026-12-01T10:00:00.000Z",
      message_id: "<msg-1@example.com>",
    },
    forwarded_from: "Billing <billing@vendor.example>",
    text: "Default body text.",
    html: null,
    attachments: [],
    ...overrides,
  };
}

async function makeInboxItem(opts: {
  id: string;
  tags?: string[];
  metadata?: Partial<ItemMetadata>;
  content?: Partial<ItemContent>;
  messageIdHmac?: string;
  createdAt?: number;
  attachments?: AttachmentDescriptor[];
}): Promise<PutItemInput> {
  const key = await getInboxKey();
  const attachments = opts.attachments ?? [];
  const metaAttachments = attachments.map(({ index, filename, content_type, size }) => ({
    index,
    filename,
    content_type,
    size,
  }));
  const contentObj = makeContent({
    ...opts.content,
    attachments,
  });
  const body = await sealInboxBody(key, opts.id, JSON.stringify(contentObj));
  return {
    id: opts.id,
    collection: "inbox",
    tags: opts.tags ?? [],
    metadata: makeMetadata({
      attachments: metaAttachments,
      ...opts.metadata,
    }),
    summary: null,
    messageIdHmac: opts.messageIdHmac ?? `hmac-${opts.id}`,
    attachmentCount: attachments.length,
    createdAt: opts.createdAt ?? 1_700_000_000_000,
    body,
  };
}

function makeVaultItem(opts: {
  id: string;
  tags?: string[];
  messageIdHmac?: string;
  createdAt?: number;
  attachmentCount?: number;
}): PutItemInput {
  const summary: SealedSummaryEnvelope = {
    v: 1,
    alg: "RSA-OAEP-256+A256GCM",
    wrappedKey: "fake-wrapped-key",
    summary: { iv: "fake-iv", ct: "fake-ct" },
  };
  return {
    id: opts.id,
    collection: "vault",
    tags: opts.tags ?? [],
    metadata: null,
    summary,
    messageIdHmac: opts.messageIdHmac ?? `hmac-${opts.id}`,
    attachmentCount: opts.attachmentCount ?? 0,
    createdAt: opts.createdAt ?? 1_700_000_000_000,
    body: {
      v: 1,
      alg: "RSA-OAEP-256+A256GCM",
      body: { iv: "vault-iv", ct: "vault-ct" },
    },
  };
}

describe("GateDO schema & atomic putItem", () => {
  it("creates all 4 SQLite tables with expected columns and indexes", async () => {
    const stub = freshStub("schema");
    await stub.isAgentsEnabled();

    await runInDurableObject(stub, async (_instance, state) => {
      const tables = state.storage.sql
        .exec<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name",
        )
        .toArray()
        .map((r) => r.name);
      expect(tables).toEqual([
        "access_requests",
        "config",
        "item_bodies",
        "items",
      ]);

      const accessCols = state.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(access_requests)")
        .toArray()
        .map((r) => r.name);
      expect(accessCols).toContain("include_html");
      expect(accessCols).toEqual([
        "request_id",
        "agent_id",
        "reason",
        "tags_json",
        "include_html",
        "status",
        "created_at",
        "expires_at",
      ]);

      const itemCols = state.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(items)")
        .toArray()
        .map((r) => r.name);
      expect(itemCols).toEqual([
        "id",
        "collection",
        "tags_json",
        "metadata_json",
        "summary_json",
        "message_id_hmac",
        "attachment_count",
        "created_at",
      ]);

      const indexes = state.storage.sql
        .exec<{ name: string }>(
          "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .toArray()
        .map((r) => r.name);
      expect(indexes).toContain("idx_items_collection_id");
      expect(indexes).toContain("idx_access_requests_expires");
    });
  });

  it("writes items and item_bodies atomically and rejects duplicate message_id_hmac", async () => {
    const stub = freshStub("put");
    const id1 = generateUuidV7(1_700_000_000_000);
    const id2 = generateUuidV7(1_700_000_001_000);
    const item1 = await makeInboxItem({ id: id1, messageIdHmac: "shared-hmac" });
    const item2 = await makeInboxItem({ id: id2, messageIdHmac: "shared-hmac" });

    expect(await stub.hasMessageId("shared-hmac")).toBe(false);
    expect(await stub.putItem(item1)).toEqual({ ok: true });
    expect(await stub.hasMessageId("shared-hmac")).toBe(true);

    // Duplicate message_id_hmac rejected without leaving orphan rows
    expect(await stub.putItem(item2)).toEqual({
      ok: false,
      errorCode: "duplicate_message_id",
    });

    await runInDurableObject(stub, async (_instance, state) => {
      const itemCount = state.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM items")
        .one().c;
      const bodyCount = state.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM item_bodies")
        .one().c;
      expect(itemCount).toBe(1);
      expect(bodyCount).toBe(1);
    });
  });

  it("runs lazy cleanup for expired access_requests on DO entry", async () => {
    const stub = freshStub("cleanup");
    await stub.isAgentsEnabled();

    await runInDurableObject(stub, async (_instance, state) => {
      const now = Date.now();
      state.storage.sql.exec(
        "INSERT INTO access_requests (request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "expired-req",
        "agent-alpha",
        "old",
        "[]",
        0,
        "pending",
        now - 20_000,
        now - 1_000,
      );
      state.storage.sql.exec(
        "INSERT INTO access_requests (request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "live-req",
        "agent-alpha",
        "new",
        "[]",
        0,
        "pending",
        now,
        now + 60_000,
      );
    });

    await stub.tagsList();

    await runInDurableObject(stub, async (_instance, state) => {
      const ids = state.storage.sql
        .exec<{ request_id: string }>("SELECT request_id FROM access_requests")
        .toArray()
        .map((r) => r.request_id);
      expect(ids).toEqual(["live-req"]);
    });
  });
});

describe("GateDO tagsList", () => {
  it("aggregates totals and per-tag counts across inbox and vault without vault metadata", async () => {
    const stub = freshStub("tags");
    await stub.putItem(
      await makeInboxItem({ id: generateUuidV7(1_700_000_001_000), tags: ["receipt", "travel"] }),
    );
    await stub.putItem(
      await makeInboxItem({ id: generateUuidV7(1_700_000_002_000), tags: ["travel"] }),
    );
    await stub.putItem(
      await makeInboxItem({ id: generateUuidV7(1_700_000_003_000), tags: [] }),
    );
    await stub.putItem(
      makeVaultItem({ id: generateUuidV7(1_700_000_004_000), tags: ["tax", "medical"] }),
    );
    await stub.putItem(
      makeVaultItem({ id: generateUuidV7(1_700_000_005_000), tags: ["tax"] }),
    );

    const res = await stub.tagsList();
    expect(res).toEqual({
      inbox: {
        total: 3,
        tags: { receipt: 1, travel: 2 },
      },
      vault: {
        total: 2,
        tags: { medical: 1, tax: 2 },
      },
    });
  });
});

describe("GateDO inboxList", () => {
  it("returns newest first, excludes vault items, filters accurately, and paginates with before/after/limit", async () => {
    const stub = freshStub("list");
    const id1 = generateUuidV7(1_700_000_001_000);
    const id2 = generateUuidV7(1_700_000_002_000);
    const id3 = generateUuidV7(1_700_000_003_000);
    const id4 = generateUuidV7(1_700_000_004_000);
    const vaultId = generateUuidV7(1_700_000_005_000);

    await stub.putItem(
      await makeInboxItem({
        id: id1,
        createdAt: 1_700_000_001_000,
        tags: ["news"],
        metadata: {
          from: "Forwarder <owner@example.com>",
          forwarded_from: "Digest <digest@alpha.org>",
          subject: "Weekly Alpha Digest",
        },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: id2,
        createdAt: 1_700_000_002_000,
        tags: ["travel", "booking"],
        metadata: {
          from: "owner@example.com",
          forwarded_from: "Airlines <noreply@fly.example>",
          subject: "Boarding Pass",
        },
        attachments: [
          {
            index: 0,
            filename: "Itinerary-2026.PDF",
            content_type: "application/pdf",
            size: 12000,
            blob_key: `inbox/${id2}/0`,
            iv: "AAAAAAAAAAAAAAAA",
          },
        ],
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: id3,
        createdAt: 1_700_000_003_000,
        tags: ["receipt"],
        metadata: {
          from: "special-sender@example.com",
          forwarded_from: null,
          subject: "Hardware Store",
        },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: id4,
        createdAt: 1_700_000_004_000,
        tags: ["travel"],
        metadata: {
          from: "owner@example.com",
          forwarded_from: "Hotel <stay@hotels.example>",
          subject: "Reservation Confirmed",
        },
      }),
    );
    await stub.putItem(makeVaultItem({ id: vaultId, tags: ["travel"] }));

    // All inbox, newest first
    const all = await stub.inboxList({});
    expect(all.items.map((i) => i.id)).toEqual([id4, id3, id2, id1]);
    expect(all.next_before).toBeNull();

    // Filter tags (any-of)
    const byTags = await stub.inboxList({ tags: ["receipt", "booking"] });
    expect(byTags.items.map((i) => i.id)).toEqual([id3, id2]);

    // Filter from (case-insensitive against forwarded_from AND from)
    expect((await stub.inboxList({ from: "FLY.EXAMPLE" })).items.map((i) => i.id)).toEqual([id2]);
    expect((await stub.inboxList({ from: "SPECIAL-SENDER" })).items.map((i) => i.id)).toEqual([id3]);

    // Filter q (case-insensitive against subject AND attachment filename)
    expect((await stub.inboxList({ q: "ALPHA" })).items.map((i) => i.id)).toEqual([id1]);
    expect((await stub.inboxList({ q: "itinerary-2026.pdf" })).items.map((i) => i.id)).toEqual([id2]);

    // Filter since / until against created_at
    const windowRes = await stub.inboxList({
      since: 1_700_000_002_000,
      until: 1_700_000_003_000,
    });
    expect(windowRes.items.map((i) => i.id)).toEqual([id3, id2]);

    // Filter has_attachments
    expect((await stub.inboxList({ has_attachments: true })).items.map((i) => i.id)).toEqual([id2]);
    expect((await stub.inboxList({ has_attachments: false })).items.map((i) => i.id)).toEqual([
      id4,
      id3,
      id1,
    ]);

    // Pagination: limit, before, after
    const page1 = await stub.inboxList({ limit: 2 });
    expect(page1.items.map((i) => i.id)).toEqual([id4, id3]);
    expect(page1.next_before).toBe(id3);

    const page2 = await stub.inboxList({ before: page1.next_before!, limit: 2 });
    expect(page2.items.map((i) => i.id)).toEqual([id2, id1]);
    expect(page2.next_before).toBeNull();

    const newer = await stub.inboxList({ after: id2 });
    expect(newer.items.map((i) => i.id)).toEqual([id4, id3]);
    expect(newer.next_before).toBeNull();
  });

  it("clamps limit against 0, negative, >100, and non-finite values (NaN/±Infinity)", async () => {
    const stub = freshStub("list-limit-clamp");
    await stub.isAgentsEnabled();

    const ids: string[] = [];
    const metadataJson = JSON.stringify(makeMetadata());
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.transactionSync(() => {
        for (let i = 1; i <= 101; i++) {
          const ts = 1_700_000_000_000 + i * 1000;
          const id = generateUuidV7(ts);
          ids.push(id);
          state.storage.sql.exec(
            `INSERT INTO items (
              id, collection, tags_json, metadata_json, summary_json,
              message_id_hmac, attachment_count, created_at
            ) VALUES (?, 'inbox', '[]', ?, NULL, ?, 0, ?)`,
            id,
            metadataJson,
            `hmac-clamp-${i}`,
            ts,
          );
        }
      });
    });

    expect((await stub.inboxList({ limit: 0 })).items).toHaveLength(1);
    expect((await stub.inboxList({ limit: -5 })).items).toHaveLength(1);

    const nanRes = await stub.inboxList({ limit: Number.NaN });
    expect(nanRes.items).toHaveLength(LIMITS.INBOX_LIST_DEFAULT_LIMIT);
    expect(nanRes.next_before).not.toBeNull();

    const posInfRes = await stub.inboxList({ limit: Number.POSITIVE_INFINITY });
    expect(posInfRes.items).toHaveLength(LIMITS.INBOX_LIST_DEFAULT_LIMIT);
    expect(posInfRes.next_before).not.toBeNull();

    const negInfRes = await stub.inboxList({ limit: Number.NEGATIVE_INFINITY });
    expect(negInfRes.items).toHaveLength(LIMITS.INBOX_LIST_DEFAULT_LIMIT);
    expect(negInfRes.next_before).not.toBeNull();

    const overRes = await stub.inboxList({ limit: 101 });
    expect(overRes.items).toHaveLength(LIMITS.INBOX_LIST_MAX_LIMIT);
    expect(overRes.next_before).toBe(overRes.items[99].id);

    const tailRes = await stub.inboxList({
      before: overRes.next_before!,
      limit: 101,
    });
    expect(tailRes.items.map((i) => i.id)).toEqual([ids[0]]);
    expect(tailRes.next_before).toBeNull();
  });
});

describe("GateDO inboxRead", () => {
  it("excludes vault IDs, deduplicates preserving order, and applies HTML omission/auto-include rules", async () => {
    const stub = freshStub("read-html");
    const idLongText = generateUuidV7(1_700_000_001_000);
    const idLongTextNoHtml = generateUuidV7(1_700_000_002_000);
    const idShortText = generateUuidV7(1_700_000_003_000);
    const idNullText = generateUuidV7(1_700_000_004_000);
    const idVault = generateUuidV7(1_700_000_005_000);

    const longText = "a".repeat(200);
    const shortText = " ".repeat(250) + "a".repeat(199);

    await stub.putItem(
      await makeInboxItem({
        id: idLongText,
        tags: ["news"],
        content: { text: longText, html: "<p>Full HTML</p>" },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: idLongTextNoHtml,
        content: { text: longText, html: "   " },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: idShortText,
        content: { text: shortText, html: "<p>Stub fallback</p>" },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: idNullText,
        content: { text: null, html: "<p>HTML only</p>" },
      }),
    );
    await stub.putItem(makeVaultItem({ id: idVault, tags: ["tax"] }));

    const res = await stub.inboxRead({
      agentId: "agent-alpha",
      ids: [
        idLongText,
        idVault,
        idLongTextNoHtml,
        idLongText, // duplicate
        idShortText,
        idNullText,
        "non-existent-id",
      ],
    });

    expect(res.missing).toEqual([idVault, "non-existent-id"]);
    expect(res.truncated).toEqual([]);
    expect(res.items.map((i) => i.id)).toEqual([
      idLongText,
      idLongTextNoHtml,
      idShortText,
      idNullText,
    ]);

    expect(res.items[0].content.html).toBeNull();
    expect(res.items[0].has_html).toBe(true);

    expect(res.items[1].content.html).toBeNull();
    expect(res.items[1].has_html).toBe(false);

    expect(res.items[2].content.html).toBe("<p>Stub fallback</p>");
    expect(res.items[2].has_html).toBe(false);

    expect(res.items[3].content.html).toBe("<p>HTML only</p>");
    expect(res.items[3].has_html).toBe(false);

    // include_html: true overrides omission
    const withHtml = await stub.inboxRead({
      agentId: "agent-alpha",
      ids: [idLongText],
      include_html: true,
    });
    expect(withHtml.items[0].content.html).toBe("<p>Full HTML</p>");
    expect(withHtml.items[0].has_html).toBe(false);
  });

  it("splits inline_candidates vs downloadable_attachments and mints single-use tokens", async () => {
    const stub = freshStub("read-att");
    const id = generateUuidV7(1_700_000_001_000);
    const inlineAtt: AttachmentDescriptor = {
      index: 0,
      filename: "invite.ics",
      content_type: "application/octet-stream",
      size: 1024,
      blob_key: `inbox/${id}/0`,
      iv: "AAAAAAAAAAAAAAAA",
    };
    const binaryAtt: AttachmentDescriptor = {
      index: 1,
      filename: "invoice.pdf",
      content_type: "application/pdf",
      size: 50_000,
      blob_key: `inbox/${id}/1`,
      iv: "BBBBBBBBBBBBBBBB",
    };
    const largeTextAtt: AttachmentDescriptor = {
      index: 2,
      filename: "log.txt",
      content_type: "text/plain",
      size: LIMITS.INLINE_ATTACHMENT_BYTES + 1,
      blob_key: `inbox/${id}/2`,
      iv: "CCCCCCCCCCCCCCCC",
    };

    await stub.putItem(
      await makeInboxItem({
        id,
        attachments: [inlineAtt, binaryAtt, largeTextAtt],
      }),
    );

    const res = await stub.inboxRead({ agentId: "agent-alpha", ids: [id] });
    expect(res.items).toHaveLength(1);
    const item = res.items[0];
    expect(item.inline_candidates).toEqual([inlineAtt]);
    expect(item.downloadable_attachments).toHaveLength(2);

    const pdfDl = item.downloadable_attachments[0];
    expect(pdfDl.index).toBe(1);
    expect(pdfDl.filename).toBe("invoice.pdf");
    expect(pdfDl.content_type).toBe("application/pdf");
    expect(pdfDl.size).toBe(50_000);
    expect(pdfDl.expires_in_seconds).toBe(180);
    expect(pdfDl.single_use).toBe(true);
    expect(pdfDl.download_url).toMatch(/^http:\/\/127\.0\.0\.1:3000\/d\/[A-Za-z0-9_-]{43}$/);

    // Clean up both minted tokens by claiming them
    const pdfToken = pdfDl.download_url.split("/d/")[1];
    const claimedPdf = await stub.claimDownloadToken(pdfToken);
    expect(claimedPdf).toEqual({
      status: "ok",
      meta: {
        agentId: "agent-alpha",
        collection: "inbox",
        blobKey: binaryAtt.blob_key,
        itemKey: null,
        iv: binaryAtt.iv,
        itemId: id,
        attIndex: 1,
        filename: "invoice.pdf",
        contentType: "application/pdf",
        size: 50_000,
      },
    });

    const logToken = item.downloadable_attachments[1].download_url.split("/d/")[1];
    const claimedLog = await stub.claimDownloadToken(logToken);
    expect(claimedLog.status).toBe("ok");
  });

  it("enforces 2 MB cumulative text cap and does not mint tokens for truncated items", async () => {
    const stub = freshStub("read-cap");
    const id1 = generateUuidV7(1_700_000_001_000);
    const id2 = generateUuidV7(1_700_000_002_000);
    const bigText = "x".repeat(1_200_000);

    await stub.putItem(
      await makeInboxItem({
        id: id1,
        content: { text: bigText },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: id2,
        content: { text: bigText },
        attachments: [
          {
            index: 0,
            filename: "never-minted.pdf",
            content_type: "application/pdf",
            size: 1000,
            blob_key: `inbox/${id2}/0`,
            iv: "DDDDDDDDDDDDDDDD",
          },
        ],
      }),
    );

    const res = await stub.inboxRead({ agentId: "agent-alpha", ids: [id1, id2] });
    expect(res.items.map((i) => i.id)).toEqual([id1]);
    expect(res.truncated).toEqual([id2]);
    expect(res.missing).toEqual([]);

    // Confirm no download tokens were minted for the truncated item
    await runInDurableObject(stub, async (instance) => {
      const tokens = (instance as unknown as { downloadTokens: Map<string, unknown> })
        .downloadTokens;
      expect(tokens.size).toBe(0);
    });
  });

  it("enforces LIMITS.INBOX_READ_MAX_IDS (20 passes, 21 throws RangeError)", async () => {
    const stub = freshStub("read-max-ids");
    const twenty = Array.from({ length: LIMITS.INBOX_READ_MAX_IDS }, (_, i) => `missing-${i}`);
    const twentyRes = await stub.inboxRead({ agentId: "agent-alpha", ids: twenty });
    expect(twentyRes.missing).toHaveLength(LIMITS.INBOX_READ_MAX_IDS);

    const twentyOne = [...twenty, "missing-extra"];
    await runInDurableObject(stub, async (instance) => {
      await expect(
        instance.inboxRead({ agentId: "agent-alpha", ids: twentyOne }),
      ).rejects.toThrow(RangeError);
    });
  });

  it("returns disabled and mints zero tokens if Kill Switch flips mid-inboxRead", async () => {
    const stub = freshStub("read-kill-toctou");
    const id = generateUuidV7(1_700_000_001_000);
    await stub.putItem(
      await makeInboxItem({
        id,
        attachments: [
          {
            index: 0,
            filename: "secret.pdf",
            content_type: "application/pdf",
            size: 1000,
            blob_key: `inbox/${id}/0`,
            iv: "HHHHHHHHHHHHHHHH",
          },
        ],
      }),
    );

    // Trigger Kill Switch deterministically after pre-check, during async await
    await runInDurableObject(stub, async (instance) => {
      const target = instance as unknown as {
        getInboxKey: () => Promise<CryptoKey>;
        downloadTokens: Map<string, unknown>;
      };
      const origGetInboxKey = target.getInboxKey.bind(instance);
      target.getInboxKey = async () => {
        const key = await origGetInboxKey();
        await instance.setAgentsEnabled(false);
        return key;
      };

      const res = await instance.inboxRead({ agentId: "agent-alpha", ids: [id] });
      expect(res).toEqual({
        disabled: true,
        items: [],
        missing: [],
        truncated: [],
      });
      expect(target.downloadTokens.size).toBe(0);

      await instance.setAgentsEnabled(true);
      expect(target.downloadTokens.size).toBe(0);
    });
  });
});

describe("GateDO download tokens & Kill Switch", () => {
  it("mints 256-bit tokens, burns atomically on claim, and returns base64url itemKey for vault", async () => {
    const stub = freshStub("tokens-burn");
    const rawKey = new Uint8Array(32).fill(0xab);
    const minted = await stub.mintDownloadToken({
      agentId: "agent-beta",
      collection: "vault",
      blobKey: "vault/item-1/0",
      itemKey: rawKey,
      iv: "EEEEEEEEEEEEEEEE",
      itemId: "item-1",
      attIndex: 0,
      filename: "tax.pdf",
      contentType: "application/pdf",
      size: 2048,
    });

    expect(fromBase64Url(minted.token).byteLength).toBe(32);
    expect(minted.download_url).toBe(`http://127.0.0.1:3000/d/${minted.token}`);
    expect(minted.expires_in_seconds).toBe(180);

    const first = await stub.claimDownloadToken(minted.token);
    expect(first).toEqual({
      status: "ok",
      meta: {
        agentId: "agent-beta",
        collection: "vault",
        blobKey: "vault/item-1/0",
        itemKey: toBase64Url(rawKey),
        iv: "EEEEEEEEEEEEEEEE",
        itemId: "item-1",
        attIndex: 0,
        filename: "tax.pdf",
        contentType: "application/pdf",
        size: 2048,
      },
    });

    // Second claim must fail atomically
    expect(await stub.claimDownloadToken(minted.token)).toEqual({
      status: "not_found",
    });
  });

  it("expires download tokens after TTL", async () => {
    const stub = freshStub("tokens-expire");
    const minted = await stub.mintDownloadToken(
      {
        agentId: "agent-alpha",
        collection: "inbox",
        blobKey: "inbox/item-1/0",
        itemKey: null,
        iv: "FFFFFFFFFFFFFFFF",
        itemId: "item-1",
        attIndex: 0,
        filename: "report.pdf",
        contentType: "application/pdf",
        size: 100,
      },
      180_000,
    );
    const afterMint = Date.now();

    const expired = await stub.claimDownloadToken(
      minted.token,
      afterMint + 180_000,
    );
    expect(expired).toEqual({ status: "not_found" });
  });

  it("defaults agents_enabled to true, wipes tokens on disable, and returns disabled", async () => {
    const stub = freshStub("kill-switch");
    expect(await stub.isAgentsEnabled()).toBe(true);

    const minted = await stub.mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey: "inbox/item-1/0",
      itemKey: null,
      iv: "GGGGGGGGGGGGGGGG",
      itemId: "item-1",
      attIndex: 0,
      filename: "doc.pdf",
      contentType: "application/pdf",
      size: 512,
    });

    await stub.setAgentsEnabled(false);
    expect(await stub.isAgentsEnabled()).toBe(false);
    expect(await stub.claimDownloadToken(minted.token)).toEqual({
      status: "disabled",
    });

    // Re-enabling must NOT resurrect wiped tokens
    await stub.setAgentsEnabled(true);
    expect(await stub.isAgentsEnabled()).toBe(true);
    expect(await stub.claimDownloadToken(minted.token)).toEqual({
      status: "not_found",
    });
  });

  it("resolves getConfig() before inserting token or scheduling keepalive in mintDownloadToken", async () => {
    const stub = freshStub("tokens-config-first");
    await stub.isAgentsEnabled();

    await runInDurableObject(stub, async (instance, state) => {
      const target = instance as unknown as {
        cachedConfig: unknown;
        getConfig: () => { publicBaseUrl: string };
        downloadTokens: Map<string, unknown>;
      };
      const origWaitUntil = state.waitUntil.bind(state);
      let waitUntilCalls = 0;
      state.waitUntil = (p: Promise<unknown>) => {
        waitUntilCalls++;
        return origWaitUntil(p);
      };
      target.cachedConfig = null;
      target.getConfig = () => {
        throw new Error("Simulated config failure");
      };

      await expect(
        instance.mintDownloadToken({
          agentId: "agent-alpha",
          collection: "inbox",
          blobKey: "inbox/item-1/0",
          itemKey: null,
          iv: "JJJJJJJJJJJJJJJJ",
          itemId: "item-1",
          attIndex: 0,
          filename: "fail.pdf",
          contentType: "application/pdf",
          size: 100,
        }),
      ).rejects.toThrow("Simulated config failure");

      expect(target.downloadTokens.size).toBe(0);
      expect(waitUntilCalls).toBe(0);
    });
  });

  it("refuses mintDownloadToken and inboxRead while agents_enabled is false", async () => {
    const stub = freshStub("kill-switch-mint");
    await stub.setAgentsEnabled(false);

    await runInDurableObject(stub, async (instance) => {
      await expect(
        instance.mintDownloadToken({
          agentId: "agent-alpha",
          collection: "inbox",
          blobKey: "inbox/item-1/0",
          itemKey: null,
          iv: "IIIIIIIIIIIIIIII",
          itemId: "item-1",
          attIndex: 0,
          filename: "blocked.pdf",
          contentType: "application/pdf",
          size: 100,
        }),
      ).rejects.toThrow("Agents are disabled");
    });

    const readRes = await stub.inboxRead({
      agentId: "agent-alpha",
      ids: ["some-id"],
    });
    expect(readRes).toEqual({
      disabled: true,
      items: [],
      missing: [],
      truncated: [],
    });

    await runInDurableObject(stub, async (instance) => {
      const tokens = (instance as unknown as { downloadTokens: Map<string, unknown> })
        .downloadTokens;
      expect(tokens.size).toBe(0);
    });
  });
});

describe("GateDO shouldSendErrorAlert", () => {
  it("throttles alerts to 1 per 15 min per errorKey in RAM", async () => {
    const stub = freshStub("alert-throttle");
    const t0 = 1_700_000_000_000;

    expect(await stub.shouldSendErrorAlert("oversize_raw_email", t0)).toBe(true);
    expect(
      await stub.shouldSendErrorAlert("oversize_raw_email", t0 + 14 * 60_000),
    ).toBe(false);
    expect(await stub.shouldSendErrorAlert("parse_error", t0 + 60_000)).toBe(true);
    expect(
      await stub.shouldSendErrorAlert("oversize_raw_email", t0 + 15 * 60_000),
    ).toBe(true);
  });

  it("runs lazy cleanup with real Date.now() on entry", async () => {
    const stub = freshStub("alert-cleanup");
    await stub.isAgentsEnabled();

    await runInDurableObject(stub, async (_instance, state) => {
      const now = Date.now();
      state.storage.sql.exec(
        "INSERT INTO access_requests (request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "expired-req",
        "agent-alpha",
        "old",
        "[]",
        0,
        "pending",
        now - 20_000,
        now - 1_000,
      );
      state.storage.sql.exec(
        "INSERT INTO access_requests (request_id, agent_id, reason, tags_json, include_html, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        "live-req",
        "agent-alpha",
        "new",
        "[]",
        0,
        "pending",
        now,
        now + 60_000,
      );
    });

    // Pass an old synthetic nowMs to confirm cleanup uses real Date.now()
    await stub.shouldSendErrorAlert("parse_error", 1_700_000_000_000);

    await runInDurableObject(stub, async (_instance, state) => {
      const ids = state.storage.sql
        .exec<{ request_id: string }>("SELECT request_id FROM access_requests")
        .toArray()
        .map((r) => r.request_id);
      expect(ids).toEqual(["live-req"]);
    });
  });
});
