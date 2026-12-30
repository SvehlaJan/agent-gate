import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  generateUuidV7,
  importAesKey,
  importVaultPublicKey,
  sealBytes,
  sealInboxBody,
  sealVaultBody,
  sealVaultSummary,
  sha256Base64Url,
  signSessionToken,
  toBase64Url,
  wrapItemKey,
} from "../src/crypto";
import { handleDownload } from "../src/download";
import type { GateDO } from "../src/gate-do";
import worker from "../src/index";
import { handleMcp } from "../src/mcp";
import type { Env, ItemContent, ItemMetadata } from "../src/types";
import { handleWebRequest } from "../src/web/routes";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";
const ALPHA_TOKEN = "test-token-alpha-0000000000000000";

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...typedEnv,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    NOTIFY_ON_ERRORS: "true",
    ...overrides,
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
      releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array }> }>;
      downloadTokens: Map<string, { cancelKeepalive: () => void; itemKey: Uint8Array | null }>;
      waiters: Map<string, Set<() => void>>;
      requestCreations: Map<string, number[]>;
      authFailures: Map<string, unknown>;
      errorAlertLastSent: Map<string, number>;
    };
    for (const [, r] of priv.releases) {
      for (const it of r.items) it.itemKeyRaw.fill(0);
      r.cancelKeepalive();
    }
    priv.releases.clear();
    for (const [, d] of priv.downloadTokens) {
      d.itemKey?.fill(0);
      d.cancelKeepalive();
    }
    priv.downloadTokens.clear();
    priv.waiters.clear();
    priv.requestCreations.clear();
    priv.authFailures.clear();
    priv.errorAlertLastSent.clear();
  });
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
  crypto.getRandomValues(salt);
  const authKey = new Uint8Array(32);
  crypto.getRandomValues(authKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const wrappedKey = new Uint8Array(64);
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

class SpyBlobStore implements BlobStore {
  readonly data = new Map<string, Uint8Array>();
  readonly deleted: string[] = [];
  failDelete = false;
  failGet = false;

  async put(key: string, bytes: Uint8Array): Promise<void> {
    this.data.set(key, bytes.slice());
  }
  async get(key: string): Promise<Uint8Array | null> {
    if (this.failGet) throw new Error("Simulated R2 get error");
    const v = this.data.get(key);
    return v ? v.slice() : null;
  }
  async delete(key: string): Promise<void> {
    if (this.failDelete) throw new Error("Simulated R2 delete error");
    this.deleted.push(key);
    this.data.delete(key);
  }
  async deleteMany(keys: string[]): Promise<void> {
    if (this.failDelete) throw new Error("Simulated R2 delete error");
    for (const key of keys) {
      this.deleted.push(key);
      this.data.delete(key);
    }
  }
}

async function seedInboxWithAttachment(blobs: SpyBlobStore, tags: string[], subject: string) {
  const id = generateUuidV7();
  const inboxKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
  const attBytes = encoder.encode("%PDF-1.7 inbox receipt");
  const blobKey = `inbox/${id}/0`;
  const sealedAtt = await sealBytes(
    inboxKey,
    attBytes,
    buildAad({ alg: "A256GCM", id, collection: "inbox", part: "att:0" }),
  );
  await blobs.put(blobKey, sealedAtt.ciphertext);
  const now = Date.now();
  const dateStr = new Date(now).toISOString();
  const metadata: ItemMetadata = {
    from: "owner@example.com",
    forwarded_from: null,
    subject,
    date: dateStr,
    attachments: [{ index: 0, filename: "receipt.pdf", content_type: "application/pdf", size: attBytes.byteLength }],
  };
  const content: ItemContent = {
    headers: { from: "owner@example.com", to: "inbox@example.com", subject, date: dateStr, message_id: `<${id}@example.com>` },
    forwarded_from: null,
    text: "Receipt text",
    html: null,
    attachments: [{ ...metadata.attachments[0], blob_key: blobKey, iv: toBase64Url(sealedAtt.iv) }],
  };
  await getGateStub().putItem({
    id,
    collection: "inbox",
    tags,
    metadata,
    summary: null,
    messageIdHmac: `hmac-in-${id}`,
    attachmentCount: 1,
    createdAt: now,
    body: await sealInboxBody(inboxKey, id, JSON.stringify(content)),
  });
  return { id, blobKey, iv: toBase64Url(sealedAtt.iv), size: attBytes.byteLength };
}

async function seedVaultItem(pubJwk: JsonWebKey, blobs: SpyBlobStore, tags: string[], subject: string) {
  const id = generateUuidV7();
  const rawKey = new Uint8Array(32);
  crypto.getRandomValues(rawKey);
  const aesKey = await importAesKey(rawKey, ["encrypt"]);
  const pubKey = await importVaultPublicKey(pubJwk);
  const wrappedKey = await wrapItemKey(pubKey, rawKey);
  const attBytes = encoder.encode("%PDF-1.7 vault invoice");
  const blobKey = `vault/${id}/0`;
  const sealedAtt = await sealBytes(
    aesKey,
    attBytes,
    buildAad({ alg: "RSA-OAEP-256+A256GCM", id, collection: "vault", part: "att:0" }),
  );
  await blobs.put(blobKey, sealedAtt.ciphertext);
  const now = Date.now();
  const dateStr = new Date(now).toISOString();
  const metadata: ItemMetadata = {
    from: "owner@example.com",
    forwarded_from: null,
    subject,
    date: dateStr,
    attachments: [{ index: 0, filename: "inv.pdf", content_type: "application/pdf", size: attBytes.byteLength }],
  };
  const content: ItemContent = {
    headers: { from: "owner@example.com", to: "vault@example.com", subject, date: dateStr, message_id: `<${id}@example.com>` },
    forwarded_from: null,
    text: "Vault invoice body",
    html: null,
    attachments: [{ ...metadata.attachments[0], blob_key: blobKey, iv: toBase64Url(sealedAtt.iv) }],
  };
  await getGateStub().putItem({
    id,
    collection: "vault",
    tags,
    metadata: null,
    summary: await sealVaultSummary(aesKey, id, wrappedKey, JSON.stringify(metadata)),
    messageIdHmac: `hmac-va-${id}`,
    attachmentCount: 1,
    createdAt: now,
    body: await sealVaultBody(aesKey, id, JSON.stringify(content)),
  });
  return { id, blobKey, itemKeyB64Url: toBase64Url(rawKey) };
}

describe("Phase 3: /items page, delete-blobs-first, Kill Switch, and throttled 5xx alerts", () => {
  beforeEach(async () => {
    await resetGateDo();
  });

  it("serves static /items shell with strict CSP/no-store and rejects unauthenticated or bad-origin API calls", async () => {
    const testEnv = makeEnv();
    const htmlRes = await worker.fetch(new Request(`${PUBLIC_ORIGIN}/items`), testEnv, makeCtx());
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("Content-Security-Policy")).toBe(
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    );
    expect(htmlRes.headers.get("Cache-Control")).toBe("no-store");
    expect(htmlRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(htmlRes.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(htmlRes.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    const html = await htmlRes.text();
    expect(html).not.toMatch(/<style[\s>]/i);
    expect(html).toContain('value="gate" readonly');
    expect(html).toContain('src="/assets/items.js"');
    expect(html).toContain('id="collection-seg"');
    expect(html).toContain('id="tag-chips"');
    expect(html).toContain('id="inspector-pane"');
    expect(html).toContain('id="mobile-back-btn"');
    expect(html).toContain('id="bulk-bar"');
    expect(html).toContain('id="bulk-progress"');
    expect(html).toContain('id="bulk-progress-fill"');
    expect(html).toContain('id="bulk-cancel-btn"');
    expect(html).toContain('id="import-current-file"');
    expect(html).toContain('id="import-progress-pct"');
    expect(html).toContain('id="import-spinner"');
    expect(html).toContain('id="list-toolbar"');
    expect(html).toContain('id="select-all-cb"');
    expect(html).toContain('id="list-toolbar-count"');
    expect(html).toContain('id="list-toolbar-note"');
    expect(html).toContain('id="edit-modal-scrim"');
    expect(html).toContain('id="lock-btn"');
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);

    const itemsJsRes = await worker.fetch(new Request(`${PUBLIC_ORIGIN}/assets/items.js`), testEnv, makeCtx());
    expect(itemsJsRes.status).toBe(200);
    const itemsJs = await itemsJsRes.text();
    expect(() => new Function(itemsJs)).not.toThrow();
    expect(itemsJs).toContain("select-all-cb");
    expect(itemsJs).toContain("applyRangeSelection");
    expect(itemsJs).toContain("toggleSelectAllVisible");
    expect(itemsJs).toContain("syncSelectionUi");
    expect(itemsJs).toContain("selectionAnchorId");
    expect(itemsJs).toContain("queue.splice(0, 100)");
    expect(itemsJs).toContain("bulkProgress");
    expect(itemsJs).toContain("bulkCancelRequested");
    expect(itemsJs).toContain("renderBulkProgress");
    expect(itemsJs).not.toContain("innerHTML");

    const cssRes = await worker.fetch(new Request(`${PUBLIC_ORIGIN}/assets/app.css`), testEnv, makeCtx());
    expect(cssRes.status).toBe(200);
    const css = await cssRes.text();
    expect(css).toContain(".rc-list-toolbar");
    expect(css).toContain(".rc-row.selected");
    expect(css).toContain(".rc-spinner");
    expect(css).toContain(".indeterminate");
    expect(css).toContain("prefers-reduced-motion");

    // Unauthenticated -> 401
    expect((await worker.fetch(new Request(`${PUBLIC_ORIGIN}/api/items`), testEnv, makeCtx())).status).toBe(401);
    expect((await worker.fetch(new Request(`${PUBLIC_ORIGIN}/api/items/abc`, { method: "DELETE" }), testEnv, makeCtx())).status).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: false }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);

    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    // Mismatched Origin -> 403
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/abc`, {
            method: "DELETE",
            headers: { Authorization: `Bearer ${session}`, Origin: "https://evil.example" },
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
            method: "PUT",
            headers: {
              Authorization: `Bearer ${session}`,
              Origin: "https://evil.example",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ enabled: false }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(403);

    // Non-JSON PUT -> 415
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
            method: "PUT",
            headers: { Authorization: `Bearer ${session}`, "Content-Type": "text/plain" },
            body: "false",
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(415);

    // Oversize chunked PUT > 64 KB -> 413
    const bigStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(LIMITS.MAX_HTTP_BODY_BYTES + 10));
        c.close();
      },
    });
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
            method: "PUT",
            headers: { Authorization: `Bearer ${session}`, "Content-Type": "application/json" },
            body: bigStream,
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(413);
  });

  it("lists both collections with filters/pagination and enforces delete-blobs-first with throttled 5xx alert on failure", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    const blobs = new SpyBlobStore();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    const inItem = await seedInboxWithAttachment(blobs, ["shopping"], "Order #1");
    await new Promise((r) => setTimeout(r, 5));
    const vaItem = await seedVaultItem(publicKeyJwk, blobs, ["tax"], "Tax Invoice #2");

    // GET /api/items (all)
    const allRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items`, {
        headers: { Authorization: `Bearer ${session}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(allRes.status).toBe(200);
    const allData = (await allRes.json()) as {
      agentsEnabled: boolean;
      items: Array<{ id: string; collection: string; wrappedKey?: string; metadata?: ItemMetadata }>;
      next_before: string | null;
    };
    expect(allData.agentsEnabled).toBe(true);
    expect(allData.items.map((i) => i.id)).toEqual([vaItem.id, inItem.id]);
    expect(allData.items[0].collection).toBe("vault");
    expect(typeof allData.items[0].wrappedKey).toBe("string");
    expect(allData.items[1].collection).toBe("inbox");
    expect(allData.items[1].metadata?.subject).toBe("Order #1");

    // Filter by collection and tag
    const vaOnly = (await (
      await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/items?collection=vault&tag=tax`, {
          headers: { Authorization: `Bearer ${session}` },
        }),
        testEnv,
        makeCtx(),
      )
    ).json()) as { items: Array<{ id: string }> };
    expect(vaOnly.items.map((i) => i.id)).toEqual([vaItem.id]);

    // Pagination with limit=1
    const page1 = (await (
      await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/items?limit=1`, {
          headers: { Authorization: `Bearer ${session}` },
        }),
        testEnv,
        makeCtx(),
      )
    ).json()) as { items: Array<{ id: string }>; next_before: string | null };
    expect(page1.items.map((i) => i.id)).toEqual([vaItem.id]);
    expect(page1.next_before).toBe(vaItem.id);

    // Delete failure on BlobStore -> 500, SQLite rows STAY INTACT, throttled Telegram alert fires ONCE for 2 failures!
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    blobs.failDelete = true;
    const delFail1 = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session}`, Origin: PUBLIC_ORIGIN },
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`),
      testEnv,
      "del-fail-1",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(delFail1?.status).toBe(500);

    const delFail2 = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session}`, Origin: PUBLIC_ORIGIN },
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`),
      testEnv,
      "del-fail-2",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(delFail2?.status).toBe(500);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toContain("items.delete blob_delete_failed");

    // SQLite row and blob MUST still exist!
    expect(await getGateStub().getItemDeleteInfo(vaItem.id)).not.toBeNull();
    expect(blobs.data.has(vaItem.blobKey)).toBe(true);

    // Retry with healthy BlobStore -> deletes blob first, then SQLite atomically!
    blobs.failDelete = false;
    const delOk = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session}`, Origin: PUBLIC_ORIGIN },
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`),
      testEnv,
      "del-ok",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(delOk?.status).toBe(200);
    expect(blobs.deleted).toEqual([vaItem.blobKey]);
    expect(blobs.data.has(vaItem.blobKey)).toBe(false);
    expect(await getGateStub().getItemDeleteInfo(vaItem.id)).toBeNull();

    // Deleting missing item returns 404 and does NOT fire a Telegram alert.
    const delMissing = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session}`, Origin: PUBLIC_ORIGIN },
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`),
      testEnv,
      "del-404",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(delMissing?.status).toBe(404);
    expect(alerts).toHaveLength(1);
  });

  it("toggles Kill Switch via PUT /api/agents-enabled, waking waits, blocking /mcp & /d/:token, and restoring access", async () => {
    const testEnv = makeEnv();
    await setupVault();
    const blobs = new SpyBlobStore();
    const inItem = await seedInboxWithAttachment(blobs, ["shopping"], "Order #9");
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    // Mint a live download token and start a waiting vault_result long-poll.
    const minted = await getGateStub().mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey: inItem.blobKey,
      itemKey: null,
      iv: inItem.iv,
      itemId: inItem.id,
      attIndex: 0,
      filename: "receipt.pdf",
      contentType: "application/pdf",
      size: inItem.size,
    });

    const created = await getGateStub().createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "ks check",
      tags: [],
      includeRaw: false,
    });
    if (!created.ok) throw new Error("expected ok");

    const waiter = handleMcp(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ALPHA_TOKEN}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "access_result",
            arguments: { request_id: created.requestId, wait_seconds: 20 },
          },
        }),
      }),
      testEnv,
      makeCtx(),
      "ks-wait",
    );
    await new Promise((r) => setTimeout(r, 40));

    // Toggle Kill Switch OFF via HTTP API.
    const offRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
          Authorization: `Bearer ${session}`,
        },
        body: JSON.stringify({ enabled: false }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(offRes.status).toBe(200);
    expect(await offRes.json()).toEqual({ ok: true, enabled: false });

    // Waiting long-poll woke with 403!
    expect((await waiter).status).toBe(403);

    // Live download URL immediately blocked with 403!
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    const dlBlocked = await handleDownload(
      new Request(minted.download_url),
      minted.token,
      testEnv,
      "ks-dl",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(dlBlocked.status).toBe(403);
    expect(alerts).toHaveLength(0); // never alert on 403!

    // /mcp blocked with 403.
    const mcpBlocked = await handleMcp(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ALPHA_TOKEN}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      }),
      testEnv,
      makeCtx(),
      "ks-mcp",
    );
    expect(mcpBlocked.status).toBe(403);

    // Turn Kill Switch back ON -> /mcp restored (200)!
    const onRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/agents-enabled`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
          Authorization: `Bearer ${session}`,
        },
        body: JSON.stringify({ enabled: true }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(onRes.status).toBe(200);

    const mcpRestored = await handleMcp(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ALPHA_TOKEN}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
      }),
      testEnv,
      makeCtx(),
      "ks-restored",
    );
    expect(mcpRestored.status).toBe(200);

    // Throttled 5xx alert on /d/:token blob_get_failed (and NOT on 404).
    blobs.failGet = true;
    const mint2 = await getGateStub().mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey: inItem.blobKey,
      itemKey: null,
      iv: inItem.iv,
      itemId: inItem.id,
      attIndex: 0,
      filename: "receipt.pdf",
      contentType: "application/pdf",
      size: inItem.size,
    });
    const mint3 = await getGateStub().mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey: inItem.blobKey,
      itemKey: null,
      iv: inItem.iv,
      itemId: inItem.id,
      attIndex: 0,
      filename: "receipt.pdf",
      contentType: "application/pdf",
      size: inItem.size,
    });
    const dlErr1 = await handleDownload(
      new Request(mint2.download_url),
      mint2.token,
      testEnv,
      "dl-err-1",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    const dlErr2 = await handleDownload(
      new Request(mint3.download_url),
      mint3.token,
      testEnv,
      "dl-err-2",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(dlErr1.status).toBe(500);
    expect(dlErr2.status).toBe(500);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toContain("attachment.download blob_get_failed");

    const dl404 = await handleDownload(
      new Request(`${PUBLIC_ORIGIN}/d/${"a".repeat(40)}`),
      "a".repeat(40),
      testEnv,
      "dl-404",
      { blobStore: blobs, fetchFn: tgFetch },
    );
    expect(dl404.status).toBe(404);
    expect(alerts).toHaveLength(1);
  });

  it("purges live RAM download tokens and active releases when an item is deleted", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    const blobs = new SpyBlobStore();
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    const stub = getGateStub();

    const vaItem = await seedVaultItem(publicKeyJwk, blobs, ["tax"], "Purge Me");
    const created = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "read before delete",
      tags: ["tax"],
      includeRaw: true,
    });
    if (!created.ok) throw new Error("expected ok");
    const approved = await stub.commitRelease({
      requestId: created.requestId,
      kind: "vault",
      releaseMode: "raw",
      items: [
        {
          id: vaItem.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["tax"],
          sender: "owner@example.com",
          subject: "Purge Me",
          markdown: "Purge body",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: vaItem.itemKeyB64Url,
        },
      ],
    });
    expect(approved).toEqual({ ok: true, decision: "approved", itemCount: 1 });

    // Mint a live download token referencing this item.
    const liveToken = await stub.mintDownloadToken({
      agentId: "agent-alpha",
      collection: "vault",
      blobKey: vaItem.blobKey,
      itemKey: new Uint8Array(32),
      iv: "AAAAAAAAAAAAAAAA",
      itemId: vaItem.id,
      attIndex: 0,
      filename: "inv.pdf",
      contentType: "application/pdf",
      size: 10,
    });

    const delRes = await handleWebRequest(
      new Request(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session}`, Origin: PUBLIC_ORIGIN },
      }),
      new URL(`${PUBLIC_ORIGIN}/api/items/${vaItem.id}`),
      testEnv,
      "del-purge",
      { blobStore: blobs },
    );
    expect(delRes?.status).toBe(200);

    // Live download token and active release must both be gone immediately.
    expect(await stub.claimDownloadToken(liveToken.token)).toEqual({ status: "not_found" });
    expect(
      await stub.claimAccessResult({ requestId: created.requestId, agentId: "agent-alpha" }),
    ).toEqual({ status: "not_found" });
  });
});
