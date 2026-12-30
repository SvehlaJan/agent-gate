import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  fromBase64Url,
  generateUuidV7,
  importAesKey,
  importVaultPublicKey,
  openVaultSummary,
  sealBytes,
  sealInboxBody,
  sealVaultBody,
  sealVaultSummary,
  sha256Base64Url,
  signSessionToken,
  toBase64Url,
  wrapItemKey,
} from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import worker from "../src/index";
import type { Env, ItemContent, ItemMetadata, SealedPayload, TagsListResult } from "../src/types";
import { handleWebRequest } from "../src/web/routes";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

function makeEnv(): Env {
  return {
    ...typedEnv,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    NOTIFY_ON_ERRORS: "true",
  };
}

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
}

async function resetGateDo(): Promise<void> {
  const stub = getGateStub();
  await runInDurableObject(stub, async (instance, state) => {
    state.storage.sql.exec("DELETE FROM items");
    state.storage.sql.exec("DELETE FROM item_bodies");
    state.storage.sql.exec("DELETE FROM access_requests");
    state.storage.sql.exec("DELETE FROM config");
    const priv = instance as unknown as {
      releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array | null }> }>;
      downloadTokens: Map<string, { cancelKeepalive: () => void; itemKey: Uint8Array | null }>;
      waiters: Map<string, Set<() => void>>;
      errorAlertLastSent: Map<string, number>;
    };
    for (const [, r] of priv.releases) {
      for (const it of r.items) it.itemKeyRaw?.fill(0);
      r.cancelKeepalive();
    }
    priv.releases.clear();
    for (const [, d] of priv.downloadTokens) {
      d.itemKey?.fill(0);
      d.cancelKeepalive();
    }
    priv.downloadTokens.clear();
    priv.waiters.clear();
    priv.errorAlertLastSent.clear();
  });
}

class TrackingBlobStore implements BlobStore {
  readonly data = new Map<string, Uint8Array>();
  readonly deleteManyCalls: string[][] = [];
  failKeys = new Set<string>();

  async put(key: string, bytes: Uint8Array): Promise<void> {
    this.data.set(key, bytes.slice());
  }
  async get(key: string): Promise<Uint8Array | null> {
    const v = this.data.get(key);
    return v ? v.slice() : null;
  }
  async delete(key: string): Promise<void> {
    await this.deleteMany([key]);
  }
  async deleteMany(keys: string[]): Promise<void> {
    this.deleteManyCalls.push([...keys]);
    if (keys.some((k) => this.failKeys.has(k))) {
      throw new Error("Simulated R2 deleteMany failure");
    }
    for (const k of keys) this.data.delete(k);
  }
}

async function setupVault() {
  const kp = (await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  )) as CryptoKeyPair;
  const fullPub = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const publicKeyJwk: JsonWebKey = {
    kty: "RSA",
    alg: "RSA-OAEP-256",
    n: fullPub.n,
    e: fullPub.e,
  };
  const salt = new Uint8Array(16);
  const authKey = new Uint8Array(32);
  const iv = new Uint8Array(12);
  const wrappedKey = new Uint8Array(64);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(authKey);
  crypto.getRandomValues(iv);
  crypto.getRandomValues(wrappedKey);

  await getGateStub().completeSetup({
    publicKeyJwk,
    kdfParams: {
      v: 1,
      alg: "PBKDF2-SHA256",
      salt: toBase64Url(salt),
      iterations: LIMITS.PBKDF2_ITERATIONS,
    },
    authKeyHash: await sha256Base64Url(authKey),
    wrappedPrivateKey: {
      v: 1,
      alg: "A256GCM",
      format: "pkcs8",
      iv: toBase64Url(iv),
      wrappedKey: toBase64Url(wrappedKey),
    },
  });
  return { kp, publicKeyJwk };
}

async function seedInboxItem(opts: {
  blobs?: TrackingBlobStore;
  tags: string[];
  subject: string;
  text?: string | null;
  html?: string | null;
  forwardedDate?: string | null;
  createdAt?: number;
  attachmentCount?: number;
}) {
  const id = generateUuidV7(opts.createdAt);
  const inboxKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
  const attCount = opts.attachmentCount ?? 0;
  const descriptors = [];
  const metaAtts = [];
  for (let i = 0; i < attCount; i++) {
    const key = `inbox/${id}/${i}`;
    const bytes = encoder.encode(`att-${i}`);
    const sealed = await sealBytes(
      inboxKey,
      bytes,
      buildAad({ alg: "A256GCM", id, collection: "inbox", part: `att:${i}` }),
    );
    await opts.blobs?.put(key, sealed.ciphertext);
    descriptors.push({
      index: i,
      filename: `file-${i}.bin`,
      content_type: "application/octet-stream",
      size: bytes.byteLength,
      blob_key: key,
      iv: toBase64Url(sealed.iv),
    });
    metaAtts.push({
      index: i,
      filename: `file-${i}.bin`,
      content_type: "application/octet-stream",
      size: bytes.byteLength,
    });
  }

  const createdAt = opts.createdAt ?? Date.now();
  const dateStr = new Date(createdAt).toISOString();
  const metadata: ItemMetadata = {
    from: "owner@example.com",
    forwarded_from: "Shop <shop@example.org>",
    forwarded_date: opts.forwardedDate ?? null,
    subject: opts.subject,
    date: dateStr,
    attachments: metaAtts,
  };
  const content: ItemContent = {
    headers: {
      from: "owner@example.com",
      to: "inbox@example.com",
      subject: opts.subject,
      date: dateStr,
      message_id: `<${id}@example.com>`,
    },
    forwarded_from: metadata.forwarded_from,
    forwarded_date: opts.forwardedDate ?? null,
    text: opts.text !== undefined ? opts.text : "Plain inbox body",
    html: opts.html ?? null,
    attachments: descriptors,
  };
  await getGateStub().putItem({
    id,
    collection: "inbox",
    tags: opts.tags,
    metadata,
    summary: null,
    messageIdHmac: `hmac-in-${id}`,
    attachmentCount: attCount,
    createdAt,
    body: await sealInboxBody(inboxKey, id, JSON.stringify(content)),
  });
  return id;
}

async function seedVaultItem(pubJwk: JsonWebKey, tags: string[], subject: string, forwardedDate: string | null = "2024-01-10T00:00:00.000Z") {
  const id = generateUuidV7();
  const rawKey = new Uint8Array(32);
  crypto.getRandomValues(rawKey);
  const aesKey = await importAesKey(rawKey, ["encrypt", "decrypt"]);
  const pubKey = await importVaultPublicKey(pubJwk);
  const wrappedKey = await wrapItemKey(pubKey, rawKey);
  const now = Date.now();
  const dateStr = new Date(now).toISOString();
  const metadata: ItemMetadata = {
    from: "owner@example.com",
    forwarded_from: "Tax <tax@gov.example>",
    forwarded_date: forwardedDate,
    subject,
    date: dateStr,
    attachments: [],
  };
  const content: ItemContent = {
    headers: {
      from: "owner@example.com",
      to: "vault@example.com",
      subject,
      date: dateStr,
      message_id: `<${id}@example.com>`,
    },
    forwarded_from: metadata.forwarded_from,
    forwarded_date: forwardedDate,
    text: "Vault text body",
    html: null,
    attachments: [],
  };
  const summaryEnv = await sealVaultSummary(aesKey, id, wrappedKey, JSON.stringify(metadata));
  await getGateStub().putItem({
    id,
    collection: "vault",
    tags,
    metadata: null,
    summary: summaryEnv,
    messageIdHmac: `hmac-va-${id}`,
    attachmentCount: 0,
    createdAt: now,
    body: await sealVaultBody(aesKey, id, JSON.stringify(content)),
  });
  return { id, rawKey, itemKeyB64Url: toBase64Url(rawKey), aesKey, summaryEnv, metadata };
}

describe("Phase 4A: triage, forwarded_date overlay, bulk tags, bulk delete & inbox preview APIs", () => {
  beforeEach(async () => {
    await resetGateDo();
  });

  it("enforces route guards (401/403/405/415/413) on all new Phase 4A routes", async () => {
    const testEnv = makeEnv();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    // Unauthenticated -> 401
    expect((await worker.fetch(new Request(`${PUBLIC_ORIGIN}/api/items/id1/inbox-body`), testEnv, makeCtx())).status).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/id1`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ tags: ["a"] }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/bulk-tags`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ids: ["a"], add: ["x"] }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/bulk-delete`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ids: ["a"] }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);

    // Wrong method on /api/items/:id -> 405 Allow: PATCH, DELETE
    const methodRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/some-id`, {
        method: "GET",
        headers: { Authorization: `Bearer ${session}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(methodRes.status).toBe(405);
    expect(methodRes.headers.get("Allow")).toBe("PATCH, DELETE");

    // Bad Origin -> 403; bad Content-Type -> 415
    for (const [path, method] of [
      ["/api/items/some-id", "PATCH"],
      ["/api/items/bulk-tags", "POST"],
      ["/api/items/bulk-delete", "POST"],
    ] as const) {
      expect(
        (
          await worker.fetch(
            new Request(`${PUBLIC_ORIGIN}${path}`, {
              method,
              headers: {
                Authorization: `Bearer ${session}`,
                Origin: "https://evil.example",
                "Content-Type": "application/json",
              },
              body: "{}",
            }),
            testEnv,
            makeCtx(),
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await worker.fetch(
            new Request(`${PUBLIC_ORIGIN}${path}`, {
              method,
              headers: {
                Authorization: `Bearer ${session}`,
                "Content-Type": "text/plain",
              },
              body: "{}",
            }),
            testEnv,
            makeCtx(),
          )
        ).status,
      ).toBe(415);
    }

    // Oversize body -> 413
    const bigStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(LIMITS.MAX_HTTP_BODY_BYTES + 10));
        c.close();
      },
    });
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/bulk-tags`, {
            method: "POST",
            headers: { Authorization: `Bearer ${session}`, "Content-Type": "application/json" },
            body: bigStream,
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(413);
  });

  it("serves /inbox-body with HTML-stripped fallback and enforces strict vault/inbox isolation", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    const htmlOnlyId = await seedInboxItem({
      tags: ["shopping"],
      subject: "Receipt",
      text: "Short",
      html: `<style>.x{}</style><div>Order #42 ${"Z".repeat(70_000)}</div>`,
      forwardedDate: "2024-03-10T09:00:00.000Z",
    });
    const vaultItem = await seedVaultItem(publicKeyJwk, ["tax"], "Secret");

    // Vault ID on /inbox-body -> 404
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}/inbox-body`, {
            headers: { Authorization: `Bearer ${session}` },
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(404);

    const res = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${htmlOnlyId}/inbox-body`, {
        headers: { Authorization: `Bearer ${session}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      text_source: string;
      text: string;
      forwarded_date: string;
      html?: unknown;
    };
    expect(json.text_source).toBe("html_stripped");
    expect(json.html).toBeUndefined();
    expect(json.text.startsWith("Order #42 ")).toBe(true);
    expect(json.text.length).toBeLessThanOrEqual(LIMITS.HTML_PREVIEW_MAX_CHARS);
    expect(json.forwarded_date).toBe("2024-03-10T09:00:00.000Z");
  });

  it("PATCHes inbox & vault items, overlays edited forwarded_date everywhere, and filters queryInboxCandidates since/until by effective original date", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    const stub = getGateStub();

    const oldFwdId = await seedInboxItem({
      tags: ["shopping"],
      subject: "Old Receipt",
      forwardedDate: "2023-06-15T10:00:00.000Z",
      createdAt: Date.UTC(2026, 11, 25),
    });
    const vaultItem = await seedVaultItem(publicKeyJwk, ["tax"], "Vault Invoice", "2024-01-10T00:00:00.000Z");

    // GET /api/items returns tagsSummary.
    const listRes = (await (
      await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/items`, { headers: { Authorization: `Bearer ${session}` } }),
        testEnv,
        makeCtx(),
      )
    ).json()) as { tagsSummary: TagsListResult };
    expect(listRes.tagsSummary).toEqual({
      inbox: {
        total: 1,
        oldest_date: "2023-06-15T10:00:00.000Z",
        newest_date: "2023-06-15T10:00:00.000Z",
        tags: { shopping: 1 },
      },
      vault: { total: 1, tags: { tax: 1 } },
    });

    // PATCH inbox tags + forwarded_date.
    const patchInbox = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${oldFwdId}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          tags: ["Shopping", "warranty", "shopping"],
          forwarded_date: "2022-05-01T12:00:00Z",
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(patchInbox.status).toBe(200);
    const patchInboxJson = (await patchInbox.json()) as { tags: string[]; metadata: ItemMetadata; tagsSummary: TagsListResult };
    expect(patchInboxJson.tags).toEqual(["shopping", "warranty"]);
    expect(patchInboxJson.metadata.forwarded_date).toBe("2022-05-01T12:00:00.000Z");
    expect(patchInboxJson.tagsSummary.inbox.tags).toEqual({ shopping: 1, warranty: 1 });

    // inbox_read and /inbox-body BOTH overlay the edited forwarded_date.
    const readRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-token-alpha-0000000000000000",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "inbox_read", arguments: { ids: [oldFwdId] } },
        }),
      }),
      testEnv,
      makeCtx(),
    );
    const readRpc = (await readRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const readPayload = JSON.parse(readRpc.result.content[0].text) as {
      items: Array<{ date: string }>;
    };
    expect(readPayload.items[0].date).toBe("2022-05-01T12:00:00.000Z");
    const previewJson = (await (
      await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/items/${oldFwdId}/inbox-body`, {
          headers: { Authorization: `Bearer ${session}` },
        }),
        testEnv,
        makeCtx(),
      )
    ).json()) as { forwarded_date: string };
    expect(previewJson.forwarded_date).toBe("2022-05-01T12:00:00.000Z");

    // queryInboxCandidates since/until filters by effective original date (2022-05-01), NOT created_at (2026-12-25).
    const hit2022 = await stub.queryInboxCandidates({
      since: Date.UTC(2022, 0, 1),
      until: Date.UTC(2022, 11, 31, 23, 59, 59),
      limit: 10,
    });
    expect(hit2022.rows.map((i) => i.id)).toEqual([oldFwdId]);
    const miss2026 = await stub.queryInboxCandidates({
      since: Date.UTC(2026, 0, 1),
      limit: 10,
    });
    expect(miss2026.rows).toHaveLength(0);

    // Vault PATCH rejects plaintext forwarded_date, reused IV, unknown summary field, and >32768 B ct.
    const rejectPlainDate = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ forwarded_date: "2023-01-01" }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(rejectPlainDate.status).toBe(400);

    const rejectReusedIv = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ summary: vaultItem.summaryEnv.summary }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(rejectReusedIv.status).toBe(400);

    const rejectUnknownSummaryKey = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ summary: { iv: toBase64Url(new Uint8Array(12)), ct: toBase64Url(new Uint8Array(32)), extra: 1 } }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(rejectUnknownSummaryKey.status).toBe(400);

    const rejectOversizeCt = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          summary: {
            iv: toBase64Url(new Uint8Array(12).fill(7)),
            ct: toBase64Url(new Uint8Array(LIMITS.MAX_VAULT_SUMMARY_CT_BYTES + 1)),
          },
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(rejectOversizeCt.status).toBe(400);

    // Valid vault summary re-seal preserves wrappedKey verbatim and overlays on release!
    const updatedMeta: ItemMetadata = { ...vaultItem.metadata, forwarded_date: "2023-02-14T00:00:00.000Z" };
    const newEnv = await sealVaultSummary(
      vaultItem.aesKey,
      vaultItem.id,
      vaultItem.summaryEnv.wrappedKey,
      JSON.stringify(updatedMeta),
    );
    const patchVault = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaultItem.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ tags: ["tax", "archive"], summary: newEnv.summary }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(patchVault.status).toBe(200);
    const patchVaultJson = (await patchVault.json()) as {
      wrappedKey: string;
      summary: SealedPayload;
      tags: string[];
    };
    expect(patchVaultJson.wrappedKey).toBe(vaultItem.summaryEnv.wrappedKey);
    expect(patchVaultJson.tags).toEqual(["tax", "archive"]);
    expect(
      JSON.parse(
        await openVaultSummary(vaultItem.aesKey, vaultItem.id, {
          v: 1,
          alg: "RSA-OAEP-256+A256GCM",
          wrappedKey: patchVaultJson.wrappedKey,
          summary: patchVaultJson.summary,
        }),
      ).forwarded_date,
    ).toBe("2023-02-14T00:00:00.000Z");

    const req = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "check overlay",
      tags: ["tax"],
      includeRaw: false,
    });
    if (!req.ok) throw new Error("expected ok");
    const decideRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${req.requestId}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision: "approve",
          releaseMode: "markdown",
          items: [{ id: vaultItem.id, itemKey: vaultItem.itemKeyB64Url }],
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(decideRes.status).toBe(200);
    const claimed = await stub.claimAccessResult({
      requestId: req.requestId,
      agentId: "agent-alpha",
    });
    expect(claimed.status).toBe("approved");
    if (claimed.status === "approved") {
      expect(claimed.items[0].date).toBe("2023-02-14T00:00:00.000Z");
    }
  });

  it("handles bulk-tags validation, 5-tag cap, unchangedIds, and bulk-delete 200-blob cap + deleteMany + error alert", async () => {
    const testEnv = makeEnv();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    const blobs = new TrackingBlobStore();

    // bulk-tags rejects pre-dedup > 100 IDs, overlap, and add > 5.
    const tooManyIds = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-tags`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: Array.from({ length: 101 }, () => "dup"), add: ["x"] }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(tooManyIds.status).toBe(400);

    const overlap = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-tags`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: ["a"], add: ["tax"], remove: ["tax"] }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(overlap.status).toBe(400);

    const fullId = await seedInboxItem({ tags: ["t1", "t2", "t3", "t4", "t5"], subject: "Full" });
    const partialId = await seedInboxItem({ tags: ["t1"], subject: "Partial" });
    const alreadyId = await seedInboxItem({ tags: ["keep", "added"], subject: "Unchanged" });

    const btRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-tags`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: [fullId, partialId, alreadyId, "missing-id"], add: ["added"] }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(btRes.status).toBe(200);
    const btJson = (await btRes.json()) as {
      updatedIds: string[];
      unchangedIds: string[];
      skippedMaxTagsIds: string[];
      missingIds: string[];
      tagsSummary: TagsListResult;
    };
    expect(btJson.updatedIds).toEqual([partialId]);
    expect(btJson.unchangedIds).toEqual([alreadyId]);
    expect(btJson.skippedMaxTagsIds).toEqual([fullId]);
    expect(btJson.missingIds).toEqual(["missing-id"]);
    expect(btJson.tagsSummary.inbox.tags.added).toBe(2);

    // bulk-delete: 5 items with 50 attachments each = 250 blobs -> cap at 200 (4 deleted, 1 deferred).
    const bigIds: string[] = [];
    for (let i = 0; i < 5; i++) {
      bigIds.push(await seedInboxItem({ blobs, tags: ["bulk"], subject: `Big ${i}`, attachmentCount: 50 }));
    }
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      alerts.push(String((JSON.parse(String(init?.body ?? "{}")) as { text?: string }).text));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    // Simulate failure on item #2 -> stays intact, alert fires once, others proceed up to 200 blobs.
    blobs.failKeys.add(`inbox/${bigIds[1]}/0`);
    const bdRes = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-delete`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: [...bigIds, "ghost-id"] }),
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/bulk-delete`),
      testEnv,
      "bd-1",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(bdRes?.status).toBe(200);
    const bdJson = (await bdRes!.json()) as {
      deletedIds: string[];
      failedIds: string[];
      missingIds: string[];
      deferredIds: string[];
    };
    expect(bdJson.failedIds).toEqual([bigIds[1]]);
    expect(bdJson.missingIds).toEqual(["ghost-id"]);
    expect(bdJson.deletedIds).toHaveLength(4);
    expect(bdJson.deferredIds).toHaveLength(0);
    expect(alerts).toHaveLength(1);
    expect(blobs.deleteManyCalls).toHaveLength(5);
    expect(await getGateStub().getItemDeleteInfo(bigIds[1])).not.toBeNull();

    // Now test pure 200-blob cap without failures (add 5 more 50-blob items -> 4 deleted, 1 deferred).
    const capIds: string[] = [];
    for (let i = 0; i < 5; i++) {
      capIds.push(await seedInboxItem({ blobs, tags: ["cap"], subject: `Cap ${i}`, attachmentCount: 50 }));
    }
    const bdCap = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-delete`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: capIds }),
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/bulk-delete`),
      testEnv,
      "bd-cap",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(bdCap?.status).toBe(200);
    const capJson = (await bdCap!.json()) as { deletedIds: string[]; deferredIds: string[] };
    expect(capJson.deletedIds).toHaveLength(4);
    expect(capJson.deferredIds).toEqual([capIds[4]]);
  });

  it("bulk-deletes mixed 0-attachment and attachment items in one DO batch and purges live RAM tokens/releases", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    const blobs = new TrackingBlobStore();
    const stub = getGateStub();

    const noAtt1 = await seedInboxItem({ blobs, tags: ["mixed"], subject: "No Att 1", attachmentCount: 0 });
    const withAtt = await seedInboxItem({ blobs, tags: ["mixed"], subject: "With Att", attachmentCount: 2 });
    const vaultItem = await seedVaultItem(publicKeyJwk, ["mixed"], "Vault Mixed");

    const req = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "batch purge check",
      tags: ["mixed"],
      includeRaw: true,
    });
    if (!req.ok) throw new Error("expected ok");
    await stub.commitRelease({
      requestId: req.requestId,
      kind: "vault",
      releaseMode: "raw",
      items: [
        {
          id: vaultItem.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["mixed"],
          sender: "owner@example.com",
          subject: "Vault Mixed",
          markdown: "Body",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: vaultItem.itemKeyB64Url,
        },
      ],
    });
    const liveToken = await stub.mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey: `inbox/${withAtt}/0`,
      itemKey: null,
      iv: "AAAAAAAAAAAAAAAA",
      itemId: withAtt,
      attIndex: 0,
      filename: "file-0.bin",
      contentType: "application/octet-stream",
      size: 5,
    });

    const res = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/bulk-delete`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ids: [noAtt1, withAtt, vaultItem.id, "missing-mixed"] }),
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/bulk-delete`),
      testEnv,
      "bd-mixed",
      { blobStore: blobs },
    );
    expect(res?.status).toBe(200);
    const json = (await res!.json()) as {
      deletedIds: string[];
      failedIds: string[];
      missingIds: string[];
      deferredIds: string[];
      tagsSummary: TagsListResult;
    };
    expect(json.deletedIds.sort()).toEqual([noAtt1, withAtt, vaultItem.id].sort());
    expect(json.failedIds).toEqual([]);
    expect(json.missingIds).toEqual(["missing-mixed"]);
    expect(json.deferredIds).toEqual([]);
    expect(json.tagsSummary.inbox.total).toBe(0);
    expect(json.tagsSummary.vault.total).toBe(0);
    expect(blobs.deleteManyCalls).toEqual([[`inbox/${withAtt}/0`, `inbox/${withAtt}/1`]]);
    expect(await stub.claimDownloadToken(liveToken.token)).toEqual({ status: "not_found" });
    expect(
      await stub.claimAccessResult({ requestId: req.requestId, agentId: "agent-alpha" }),
    ).toEqual({ status: "not_found" });
  });
});
