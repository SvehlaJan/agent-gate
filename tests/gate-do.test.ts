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
        "kind",
        "include_raw",
        "request_params_json",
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
        "effective_date_ms",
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
        oldest_date: "2026-12-01T10:00:00.000Z",
        newest_date: "2026-12-01T10:00:00.000Z",
        tags: { receipt: 1, travel: 2 },
      },
      vault: {
        total: 2,
        tags: { medical: 1, tax: 2 },
      },
    });
  });
});

describe("GateDO queryInboxCandidates & tagsList date bounds", () => {
  it("supports date_desc, date_asc, ingested_desc, AND-match tags, exclude_tags, kind, since/until, and cursor pagination", async () => {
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
          forwarded_date: "2024-01-10T00:00:00.000Z",
        },
      }),
    );
    await stub.putItem(
      await makeInboxItem({
        id: id2,
        createdAt: 1_700_000_002_000,
        tags: ["travel", "booking"],
        metadata: {
          kind: "document",
          from: "",
          forwarded_from: null,
          subject: "Boarding Pass",
          forwarded_date: "2025-06-01T00:00:00.000Z",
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
        tags: ["receipt", "spam"],
        metadata: {
          from: "special-sender@example.com",
          forwarded_from: null,
          subject: "Hardware Store",
          forwarded_date: "2023-03-15T00:00:00.000Z",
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
          forwarded_date: "2024-07-20T00:00:00.000Z",
        },
      }),
    );
    await stub.putItem(makeVaultItem({ id: vaultId, tags: ["travel"] }));

    // tagsList includes inbox oldest/newest effective dates, NEVER vault dates
    const tags = await stub.tagsList();
    expect(tags.inbox.total).toBe(4);
    expect(tags.inbox.oldest_date).toBe("2023-03-15T00:00:00.000Z");
    expect(tags.inbox.newest_date).toBe("2025-06-01T00:00:00.000Z");
    expect(tags.vault.total).toBe(1);
    expect("oldest_date" in tags.vault).toBe(false);
    expect("newest_date" in tags.vault).toBe(false);

    // Default date_desc ordering uses effective_date_ms (id2 > id4 > id1 > id3)
    const desc = await stub.queryInboxCandidates({ limit: 10 });
    expect(desc.rows.map((r) => r.id)).toEqual([id2, id4, id1, id3]);
    expect(desc.has_more).toBe(false);

    // date_asc
    const asc = await stub.queryInboxCandidates({ sort: "date_asc", limit: 10 });
    expect(asc.rows.map((r) => r.id)).toEqual([id3, id1, id4, id2]);

    // ingested_desc uses UUIDv7 id DESC
    const ingested = await stub.queryInboxCandidates({ sort: "ingested_desc", limit: 10 });
    expect(ingested.rows.map((r) => r.id)).toEqual([id4, id3, id2, id1]);

    // tags is AND-match
    const andMatch = await stub.queryInboxCandidates({
      tags: ["travel", "booking"],
      limit: 10,
    });
    expect(andMatch.rows.map((r) => r.id)).toEqual([id2]);

    // exclude_tags
    const noSpam = await stub.queryInboxCandidates({
      exclude_tags: ["spam"],
      limit: 10,
    });
    expect(noSpam.rows.map((r) => r.id)).toEqual([id2, id4, id1]);

    // kind filter
    const docsOnly = await stub.queryInboxCandidates({ kind: "document", limit: 10 });
    expect(docsOnly.rows.map((r) => r.id)).toEqual([id2]);

    // since / until against effective_date_ms
    const windowRes = await stub.queryInboxCandidates({
      since: Date.UTC(2024, 0, 1),
      until: Date.UTC(2024, 11, 31),
      limit: 10,
    });
    expect(windowRes.rows.map((r) => r.id)).toEqual([id4, id1]);

    // Cursor pagination on date_desc
    const page1 = await stub.queryInboxCandidates({ sort: "date_desc", limit: 2 });
    expect(page1.rows.map((r) => r.id)).toEqual([id2, id4]);
    expect(page1.has_more).toBe(true);
    const last1 = page1.rows[page1.rows.length - 1];
    const page2 = await stub.queryInboxCandidates({
      sort: "date_desc",
      cursor: { key: last1.effective_date_ms, id: last1.id },
      limit: 2,
    });
    expect(page2.rows.map((r) => r.id)).toEqual([id1, id3]);
    expect(page2.has_more).toBe(false);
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
              message_id_hmac, attachment_count, created_at, effective_date_ms
            ) VALUES (?, 'inbox', '[]', ?, NULL, ?, 0, ?, ?)`,
            id,
            metadataJson,
            `hmac-clamp-${i}`,
            ts,
            ts,
          );
        }
      });
    });

    expect((await stub.queryInboxCandidates({ limit: 0 })).rows).toHaveLength(1);
    expect((await stub.queryInboxCandidates({ limit: -5 })).rows).toHaveLength(1);
    expect((await stub.queryInboxCandidates({ limit: Number.NaN })).rows).toHaveLength(
      LIMITS.INBOX_LIST_DEFAULT_LIMIT,
    );
    expect(
      (await stub.queryInboxCandidates({ limit: Number.POSITIVE_INFINITY })).rows,
    ).toHaveLength(LIMITS.INBOX_LIST_DEFAULT_LIMIT);
    expect(
      (await stub.queryInboxCandidates({ limit: Number.NEGATIVE_INFINITY })).rows,
    ).toHaveLength(LIMITS.INBOX_LIST_DEFAULT_LIMIT);

    const overRes = await stub.queryInboxCandidates({ limit: 101 });
    expect(overRes.rows).toHaveLength(LIMITS.INBOX_LIST_MAX_LIMIT);
    expect(overRes.has_more).toBe(true);
    const last = overRes.rows[overRes.rows.length - 1];
    const tailRes = await stub.queryInboxCandidates({
      cursor: { key: last.effective_date_ms, id: last.id },
      limit: 101,
    });
    expect(tailRes.rows.map((r) => r.id)).toEqual([ids[0]]);
    expect(tailRes.has_more).toBe(false);
  });

  it("remains strictly crypto-free: returns sealed bodies & handles null itemKeyRaw on deleteItem", async () => {
    const stub = freshStub("crypto-free");
    const inboxId = generateUuidV7(1_700_000_001_000);
    const vaultId = generateUuidV7(1_700_000_002_000);
    await stub.putItem(await makeInboxItem({ id: inboxId, tags: ["a"] }));
    await stub.putItem(makeVaultItem({ id: vaultId, tags: ["b"] }));

    const sealedInbox = await stub.getSealedInboxBodyRows([inboxId, vaultId, "missing"]);
    expect(sealedInbox.map((r) => r.id)).toEqual([inboxId]);
    expect(sealedInbox[0].body_json).toContain('"alg":"A256GCM"');

    const missing = await stub.findMissingInboxIds([inboxId, vaultId, "missing"]);
    expect(missing).toEqual([vaultId, "missing"]);

    const sealedVault = await stub.getSealedVaultItems([inboxId, vaultId]);
    expect(sealedVault.map((r) => r.id)).toEqual([vaultId]);

    // Null-safe deleteItem on a Markdown vault release (itemKeyB64Url = null)
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec(
        "INSERT INTO config (key, value) VALUES ('setup_completed', 'true')",
      );
    });
    const req = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "md release",
      tags: ["b"],
      includeRaw: false,
    });
    if (!req.ok) throw new Error("expected ok");
    const committed = await stub.commitRelease({
      requestId: req.requestId,
      kind: "vault",
      releaseMode: "markdown",
      items: [
        {
          id: vaultId,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["b"],
          sender: "sender@example.com",
          subject: "subj",
          markdown: "anon md",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: null,
        },
      ],
    });
    expect(committed.ok).toBe(true);
    expect(await stub.deleteItem(vaultId)).toBe(true);
    expect(
      await stub.claimAccessResult({ requestId: req.requestId, agentId: "agent-alpha" }),
    ).toEqual({ status: "not_found" });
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

  it("resolves getPublicBaseUrl() before inserting token or scheduling keepalive in mintDownloadToken", async () => {
    const stub = freshStub("tokens-config-first");
    await stub.isAgentsEnabled();

    await runInDurableObject(stub, async (instance, state) => {
      const target = instance as unknown as {
        getPublicBaseUrl: () => string;
        downloadTokens: Map<string, unknown>;
      };
      const origWaitUntil = state.waitUntil.bind(state);
      let waitUntilCalls = 0;
      state.waitUntil = (p: Promise<unknown>) => {
        waitUntilCalls++;
        return origWaitUntil(p);
      };
      target.getPublicBaseUrl = () => {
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

  it("refuses mintDownloadToken while agents_enabled is false", async () => {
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
