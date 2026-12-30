import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { R2BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  fromBase64Url,
  generateUuidV7,
  importAesKey,
  importVaultPublicKey,
  sealBytes,
  sealInboxBody,
  sealVaultBody,
  sealVaultSummary,
  sha256Base64Url,
  toBase64Url,
  wrapItemKey,
} from "../src/crypto";
import { handleDownload } from "../src/download";
import type { GateDO } from "../src/gate-do";
import { handleMcp } from "../src/mcp";
import { sendApprovalPing } from "../src/telegram";
import type { AppConfig, Env, ItemContent, ItemMetadata } from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const ALPHA_TOKEN = "test-token-alpha-0000000000000000";
const BETA_TOKEN = "test-token-beta-0000000000000000";

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
}

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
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
      requestCreations: Map<string, number[]>;
      authFailures: Map<string, unknown>;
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
    priv.requestCreations.clear();
    priv.authFailures.clear();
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
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const authKey = new Uint8Array(32);
  crypto.getRandomValues(authKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const wrappedPriv = new Uint8Array(64);
  crypto.getRandomValues(wrappedPriv);

  const publicKeyJwk: JsonWebKey = {
    kty: "RSA",
    alg: "RSA-OAEP-256",
    n: pubJwk.n,
    e: pubJwk.e,
  };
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
      wrappedKey: toBase64Url(wrappedPriv),
    },
  });
  return { kp, publicKeyJwk };
}

async function seedVaultItem(
  pubJwk: JsonWebKey,
  opts: {
    id?: string;
    tags: string[];
    subject: string;
    text?: string | null;
    html?: string | null;
    attachments?: Array<{ filename: string; contentType: string; data: Uint8Array }>;
  },
) {
  const itemId = opts.id ?? generateUuidV7();
  const rawItemKey = new Uint8Array(32);
  crypto.getRandomValues(rawItemKey);
  const aesKey = await importAesKey(rawItemKey, ["encrypt"]);
  const pubKey = await importVaultPublicKey(pubJwk);
  const wrappedKey = await wrapItemKey(pubKey, rawItemKey);

  const blobStore = new R2BlobStore(typedEnv.BLOBS);
  const descriptors = [];
  const attMeta = [];
  for (let i = 0; i < (opts.attachments ?? []).length; i++) {
    const att = opts.attachments![i];
    const blobKey = `vault/${itemId}/${i}`;
    const aad = buildAad({
      alg: "RSA-OAEP-256+A256GCM",
      id: itemId,
      collection: "vault",
      part: `att:${i}`,
    });
    const sealed = await sealBytes(aesKey, att.data, aad);
    await blobStore.put(blobKey, sealed.ciphertext);
    descriptors.push({
      index: i,
      filename: att.filename,
      content_type: att.contentType,
      size: att.data.byteLength,
      blob_key: blobKey,
      iv: toBase64Url(sealed.iv),
    });
    attMeta.push({
      index: i,
      filename: att.filename,
      content_type: att.contentType,
      size: att.data.byteLength,
    });
  }

  const createdAt = Date.now();
  const dateStr = new Date(createdAt).toISOString();
  const metadata: ItemMetadata = {
    from: "owner@example.com",
    forwarded_from: "Acme Billing <billing@acme.example>",
    subject: opts.subject,
    date: dateStr,
    attachments: attMeta,
  };
  const content: ItemContent = {
    headers: {
      from: "owner@example.com",
      to: "vault@example.com",
      subject: opts.subject,
      date: dateStr,
      message_id: `<${itemId}@example.com>`,
    },
    forwarded_from: metadata.forwarded_from,
    text: opts.text ?? "Tax invoice text body",
    html: opts.html ?? "<p>Tax invoice HTML body</p>",
    attachments: descriptors,
  };

  await getGateStub().putItem({
    id: itemId,
    collection: "vault",
    tags: opts.tags,
    metadata: null,
    summary: await sealVaultSummary(
      aesKey,
      itemId,
      wrappedKey,
      JSON.stringify(metadata),
    ),
    messageIdHmac: `hmac-vault-${itemId}`,
    attachmentCount: descriptors.length,
    createdAt,
    body: await sealVaultBody(aesKey, itemId, JSON.stringify(content)),
  });

  return {
    id: itemId,
    rawItemKey,
    itemKeyB64Url: toBase64Url(rawItemKey),
    wrappedKey,
  };
}

async function seedInboxItem(subject = "Newsletter") {
  const itemId = generateUuidV7();
  const inboxKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
  const now = Date.now();
  const dateStr = new Date(now).toISOString();
  await getGateStub().putItem({
    id: itemId,
    collection: "inbox",
    tags: ["news"],
    metadata: {
      from: "owner@example.com",
      forwarded_from: null,
      subject,
      date: dateStr,
      attachments: [],
    },
    summary: null,
    messageIdHmac: `hmac-inbox-${itemId}`,
    attachmentCount: 0,
    createdAt: now,
    body: await sealInboxBody(
      inboxKey,
      itemId,
      JSON.stringify({
        headers: {
          from: "owner@example.com",
          to: "inbox@example.com",
          subject,
          date: dateStr,
          message_id: `<${itemId}@example.com>`,
        },
        forwarded_from: null,
        text: "Inbox body",
        html: null,
        attachments: [],
      }),
    ),
  });
  return itemId;
}

async function callMcpTool(
  name: string,
  args: Record<string, unknown>,
  opts: {
    token?: string;
    fetchFn?: typeof fetch;
    signal?: AbortSignal;
  } = {},
) {
  const req = new Request("https://gate.example.com/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${opts.token ?? ALPHA_TOKEN}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    }),
    signal: opts.signal,
  });
  const res = await handleMcp(req, typedEnv, makeCtx(), "trace123", {
    fetchFn: opts.fetchFn,
  });
  const json = (await res.json()) as {
    result?: { isError?: boolean; content?: Array<{ text: string }> };
    error?: unknown;
  };
  const payload = json.result?.content?.[0]?.text
    ? JSON.parse(json.result.content[0].text)
    : json;
  return { status: res.status, isError: Boolean(json.result?.isError), payload };
}

describe("Vault approval state machine, Telegram, long-poll & releases", () => {
  const sentTelegramBodies: Array<{ url: string; body: Record<string, unknown> }> = [];
  let mockTgFetch: typeof fetch;

  beforeEach(async () => {
    await resetGateDo();
    sentTelegramBodies.length = 0;
    mockTgFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      sentTelegramBodies.push({
        url: String(input),
        body: JSON.parse(String(init?.body ?? "{}")),
      });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
        status: 200,
      });
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends minimal Telegram ping (never reason/subject) and rolls back on Telegram failure", async () => {
    await setupVault();
    const secretReason = "TOP-SECRET-REASON-XYZ-999";

    // Failing Telegram rolls back row and creation quota.
    const failFetch = vi.fn(async () => new Response("nope", { status: 500 })) as unknown as typeof fetch;
    const failed = await callMcpTool(
      "vault_request",
      { reason: secretReason, tags: ["tax"], wait_seconds: 0 },
      { fetchFn: failFetch },
    );
    expect(failed.isError).toBe(true);
    expect(String(failed.payload.error)).toMatch(/rolled back/i);

    const rowsAfterRollback = await runInDurableObject(getGateStub(), async (inst, state) => {
      const count = state.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM access_requests")
        .toArray()[0].c;
      const creats = (
        inst as unknown as { requestCreations: Map<string, number[]> }
      ).requestCreations.get("agent-alpha");
      return { count, creats: creats?.length ?? 0 };
    });
    expect(rowsAfterRollback).toEqual({ count: 0, creats: 0 });

    // Succeeding Telegram sends minimal ping with no reason, no parse_mode, and link_preview disabled.
    const ok = await callMcpTool(
      "vault_request",
      { reason: secretReason, tags: ["tax", "invoice"], wait_seconds: 0 },
      { fetchFn: mockTgFetch },
    );
    expect(ok.isError).toBe(false);
    expect(ok.payload.status).toBe("pending");
    expect(typeof ok.payload.request_id).toBe("string");
    expect(String(ok.payload.next_action)).toContain("access_result");

    expect(sentTelegramBodies).toHaveLength(1);
    const tg = sentTelegramBodies[0].body;
    expect(tg.parse_mode).toBeUndefined();
    expect(tg.link_preview_options).toEqual({ is_disabled: true });
    expect(String(tg.text)).toContain("agent-alpha");
    expect(String(tg.text)).toContain("[tags: tax, invoice]");
    expect(String(tg.text)).not.toContain("[RAW]");
    expect(String(tg.text)).toContain(`/approve/${ok.payload.request_id}`);
    expect(String(tg.text)).not.toContain(secretReason);
  });

  it("enforces caps: 3 pending per agent, 6 global pending, and 20 per agent per hour", async () => {
    await setupVault();
    const stub = getGateStub();
    const t0 = 1_800_000_000_000;

    for (let i = 0; i < LIMITS.MAX_PENDING_PER_AGENT; i++) {
      const r = await stub.createAccessRequest({
        kind: "vault",
        agentId: "agent-alpha",
        reason: `r${i}`,
        tags: [],
        includeRaw: false,
        nowMs: t0,
      });
      expect(r.ok).toBe(true);
    }
    const alpha4 = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "r4",
      tags: [],
      includeRaw: false,
      nowMs: t0,
    });
    expect(alpha4.ok).toBe(false);
    if (!alpha4.ok) expect(alpha4.errorCode).toBe("too_many_pending_agent");

    for (let i = 0; i < LIMITS.MAX_PENDING_PER_AGENT; i++) {
      const r = await stub.createAccessRequest({
        kind: "vault",
        agentId: "agent-beta",
        reason: `b${i}`,
        tags: [],
        includeRaw: false,
        nowMs: t0,
      });
      expect(r.ok).toBe(true);
    }
    const gamma = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-gamma",
      reason: "g1",
      tags: [],
      includeRaw: false,
      nowMs: t0,
    });
    expect(gamma.ok).toBe(false);
    if (!gamma.ok) expect(gamma.errorCode).toBe("too_many_pending_global");

    await runInDurableObject(stub, async (inst) => {
      const map = (inst as unknown as { requestCreations: Map<string, number[]> })
        .requestCreations;
      map.set(
        "agent-delta",
        Array.from({ length: LIMITS.MAX_REQUESTS_PER_AGENT_HOUR }, () => t0 - 1000),
      );
    });
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec("DELETE FROM access_requests WHERE agent_id = 'agent-beta'");
    });
    const delta = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-delta",
      reason: "d1",
      tags: [],
      includeRaw: false,
      nowMs: t0,
    });
    expect(delta.ok).toBe(false);
    if (!delta.ok) expect(delta.errorCode).toBe("rate_limited_agent");
  });

  it("validates commitRelease guards, supports off-tag approve context, and rejects duplicate decisions", async () => {
    const { publicKeyJwk } = await setupVault();
    const inboxId = await seedInboxItem();
    const taxItem = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Tax 2026",
    });
    const medicalItem = await seedVaultItem(publicKeyJwk, {
      tags: ["medical"],
      subject: "Lab Result",
    });
    const stub = getGateStub();

    expect(await stub.getVaultItemBody(inboxId)).toBeNull();
    expect(await stub.getVaultItemBody(taxItem.id)).not.toBeNull();

    const created = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "need tax doc",
      tags: ["tax"],
      includeRaw: false,
    });
    if (!created.ok) throw new Error("expected ok");

    const ctxFiltered = await stub.getApproveContext({ requestId: created.requestId });
    expect(ctxFiltered.status).toBe("ok");
    if (ctxFiltered.status === "ok" && ctxFiltered.kind === "vault") {
      expect(ctxFiltered.items.map((i) => i.id)).toEqual([taxItem.id]);
      expect(ctxFiltered.raw).toBe(false);
    }
    const ctxAll = await stub.getApproveContext({
      requestId: created.requestId,
      all: true,
    });
    expect(ctxAll.status).toBe("ok");
    if (ctxAll.status === "ok" && ctxAll.kind === "vault") {
      expect(ctxAll.items).toHaveLength(2);
    }

    // Rejects empty items & raw release when includeRaw=false
    expect(
      (
        await stub.commitRelease({
          requestId: created.requestId,
          kind: "vault",
          releaseMode: "markdown",
          items: [],
        })
      ).ok,
    ).toBe(false);
    const rawBlocked = await stub.commitRelease({
      requestId: created.requestId,
      kind: "vault",
      releaseMode: "raw",
      items: [
        {
          id: taxItem.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["tax"],
          sender: "a@b.example",
          subject: "Tax",
          markdown: "body",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: taxItem.itemKeyB64Url,
        },
      ],
    });
    expect(rawBlocked.ok).toBe(false);
    if (!rawBlocked.ok) expect(rawBlocked.errorCode).toBe("raw_not_requested");

    // Off-tag markdown release succeeds with null itemKeyB64Url
    const approveOffTag = await stub.commitRelease({
      requestId: created.requestId,
      kind: "vault",
      releaseMode: "markdown",
      items: [
        {
          id: medicalItem.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["medical"],
          sender: "clinic@example.org",
          subject: "Lab Result",
          markdown: "redacted",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: null,
        },
      ],
    });
    expect(approveOffTag).toEqual({ ok: true, decision: "approved", itemCount: 1 });

    // Already-resolved request returns 410.
    const dupDecision = await stub.denyAccessRequest(created.requestId);
    expect(dupDecision.ok).toBe(false);
    if (!dupDecision.ok) expect(dupDecision.status).toBe(410);
  });

  it("handles deny waking waiters and cross-agent not_found on access_result", async () => {
    await setupVault();
    const stub = getGateStub();

    const r1 = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "deny test",
      tags: ["big"],
      includeRaw: false,
    });
    if (!r1.ok) throw new Error("expected ok");

    const cross = await callMcpTool(
      "access_result",
      { request_id: r1.requestId, wait_seconds: 0 },
      { token: BETA_TOKEN },
    );
    expect(cross.payload).toEqual({ status: "not_found" });

    const waitPromise = callMcpTool("access_result", {
      request_id: r1.requestId,
      wait_seconds: 20,
    });
    await new Promise((r) => setTimeout(r, 40));
    await stub.denyAccessRequest(r1.requestId);
    const waitRes = await waitPromise;
    expect(waitRes.payload).toEqual({ status: "denied" });
  });

  it("does not trigger firstReadAt on aborted long-poll, enforces 30s grace, and serves single-use raw vault PDF", async () => {
    const { publicKeyJwk } = await setupVault();
    const pdfBytes = encoder.encode("%PDF-1.7\nVault Invoice #99\n%%EOF");
    const item = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Invoice 99",
      text: "A".repeat(250),
      html: "<p>Full HTML invoice 99</p>",
      attachments: [
        { filename: "invoice.pdf", contentType: "application/pdf", data: pdfBytes },
      ],
    });
    const stub = getGateStub();

    const created = await callMcpTool(
      "vault_request",
      { reason: "need invoice", tags: ["tax"], raw: true, wait_seconds: 0 },
      { fetchFn: mockTgFetch },
    );
    const requestId = created.payload.request_id as string;
    expect(sentTelegramBodies[0].body.text).toContain("[RAW]");

    const abortCtrl = new AbortController();
    const abortedWait = callMcpTool(
      "access_result",
      { request_id: requestId, wait_seconds: 20 },
      { signal: abortCtrl.signal },
    );
    await new Promise((r) => setTimeout(r, 30));
    abortCtrl.abort();
    const abortedRes = await abortedWait;
    expect(abortedRes.status).toBe(499);

    // Fetch sealed vault body to get blob_key/iv for commitRelease
    const sealed = await stub.getSealedVaultItems([item.id]);
    const bodyEnv = JSON.parse(sealed[0].body_json) as { v: 1; alg: "RSA-OAEP-256+A256GCM"; body: { iv: string; ct: string } };
    const { openVaultBody } = await import("../src/crypto");
    const aes = await importAesKey(fromBase64Url(item.itemKeyB64Url), ["decrypt"]);
    const content = JSON.parse(await openVaultBody(aes, item.id, bodyEnv)) as ItemContent;
    const att0 = content.attachments[0];

    const approved = await stub.commitRelease({
      requestId,
      kind: "vault",
      releaseMode: "raw",
      items: [
        {
          id: item.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["tax"],
          sender: "Acme Billing <billing@acme.example>",
          subject: "Invoice 99",
          markdown: content.text,
          has_html: true,
          html: content.html,
          attachments: [
            {
              index: att0.index,
              filename: att0.filename,
              content_type: att0.content_type,
              size: att0.size,
            },
          ],
          downloadable_specs: [
            {
              index: att0.index,
              filename: att0.filename,
              content_type: att0.content_type,
              size: att0.size,
              blob_key: att0.blob_key,
              iv: att0.iv,
            },
          ],
          itemKeyB64Url: item.itemKeyB64Url,
        },
      ],
    });
    expect(approved).toEqual({ ok: true, decision: "approved", itemCount: 1 });

    const firstReadCheck = await runInDurableObject(stub, async (inst) => {
      const rel = (inst as unknown as { releases: Map<string, { firstReadAt: number | null }> }).releases.get(requestId);
      return rel?.firstReadAt ?? null;
    });
    expect(firstReadCheck).toBeNull();

    const claim1 = await callMcpTool("access_result", {
      request_id: requestId,
      wait_seconds: 0,
    });
    expect(claim1.payload.status).toBe("approved");
    expect(claim1.payload.kind).toBe("vault");
    expect(claim1.payload.release_mode).toBe("raw");
    const it1 = claim1.payload.items[0];
    expect(it1.has_html).toBe(true);
    expect(it1.html).toBe("<p>Full HTML invoice 99</p>");
    expect(it1.attachments).toHaveLength(1);
    const pdfUrl = it1.attachments[0].download_url as string;
    const pdfToken = new URL(pdfUrl).pathname.slice(3);

    const dl1 = await handleDownload(new Request(pdfUrl), pdfToken, typedEnv, "dl1");
    expect(dl1.status).toBe(200);
    expect(dl1.headers.get("Cache-Control")).toBe("no-store");
    expect(dl1.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
    expect(new Uint8Array(await dl1.arrayBuffer())).toEqual(pdfBytes);

    const dl2 = await handleDownload(new Request(pdfUrl), pdfToken, typedEnv, "dl2");
    expect(dl2.status).toBe(404);

    // Grace retry returns exact same URL (not re-minted)
    const claim2 = await callMcpTool("access_result", {
      request_id: requestId,
      wait_seconds: 0,
    });
    expect(claim2.payload.status).toBe("approved");
    expect(claim2.payload.items[0].attachments[0].download_url).toBe(pdfUrl);

    const afterGrace = await stub.claimAccessResult({
      requestId,
      agentId: "agent-alpha",
      nowMs: Date.now() + LIMITS.REDELIVERY_GRACE_MS + 1000,
    });
    expect(afterGrace).toEqual({ status: "expired" });
    const afterGrace2 = await stub.claimAccessResult({
      requestId,
      agentId: "agent-alpha",
    });
    expect(afterGrace2).toEqual({ status: "not_found" });
  });

  it("returns expired on missing RAM release (DO eviction) and wakes waits with 403 on Kill Switch", async () => {
    const { publicKeyJwk } = await setupVault();
    const item = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Evict me",
    });
    const stub = getGateStub();

    const evReq = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "evict",
      tags: [],
      includeRaw: false,
    });
    if (!evReq.ok) throw new Error("expected ok");
    await stub.commitRelease({
      requestId: evReq.requestId,
      kind: "vault",
      releaseMode: "markdown",
      items: [
        {
          id: item.id,
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["tax"],
          sender: "a@b.example",
          subject: "Evict me",
          markdown: "md",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: null,
        },
      ],
    });
    await runInDurableObject(stub, async (inst) => {
      const priv = inst as unknown as {
        releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array | null }> }>;
      };
      for (const [, r] of priv.releases) {
        for (const it of r.items) it.itemKeyRaw?.fill(0);
        r.cancelKeepalive();
      }
      priv.releases.clear();
    });
    expect(
      await stub.claimAccessResult({ requestId: evReq.requestId, agentId: "agent-alpha" }),
    ).toEqual({ status: "expired" });

    const ksReq = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "ks test",
      tags: [],
      includeRaw: false,
    });
    if (!ksReq.ok) throw new Error("expected ok");
    const waiter = callMcpTool("access_result", {
      request_id: ksReq.requestId,
      wait_seconds: 20,
    });
    await new Promise((r) => setTimeout(r, 40));
    await stub.setAgentsEnabled(false);
    const waiterRes = await waiter;
    expect(waiterRes.status).toBe(403);
  });

  it("rejects invalid request_id without logging untrusted text", async () => {
    const logged: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((msg: unknown) => {
      logged.push(String(msg));
    });
    const sentinel = "SUPER-SECRET-EXFIL-SENTINEL-12345";
    const res = await callMcpTool("access_result", {
      request_id: `${sentinel} with spaces`,
      wait_seconds: 0,
    });
    spy.mockRestore();
    expect(res.isError).toBe(true);
    expect(logged.join("\n")).not.toContain(sentinel);
  });

  it("passes AbortSignal timeout and formats [RAW] and inbox_raw pings in sendApprovalPing", async () => {
    const seen: Array<{ url: string; text: string; chatId: string; hasSignal: boolean }> = [];
    const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const b = JSON.parse(String(init?.body ?? "{}")) as { chat_id?: string; text?: string };
      seen.push({
        url: String(input),
        text: String(b.text),
        chatId: String(b.chat_id),
        hasSignal: Boolean(init?.signal),
      });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 2 } }), { status: 200 });
    }) as unknown as typeof fetch;

    const fakeConfig: AppConfig = {
      publicBaseUrl: "https://gate.example.com",
      publicOrigin: "https://gate.example.com",
      doLocationHint: "weur",
      maxRawEmailBytes: LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES,
      notifyOnErrors: false,
      logEnabled: false,
      telegramApiBase: "https://api.telegram.org",
      allowedSenders: ["owner@example.com"],
      agentTokens: new Map(),
      inboxKeyBytes: new Uint8Array(32),
      sessionSecret: "x".repeat(32),
      telegramBotToken: "  123:abc  ",
      telegramChatId: "  987654  ",
    };

    expect(
      await sendApprovalPing(
        fakeConfig,
        { traceId: "tr1", agentId: "agent-alpha", tags: ["tax"], requestId: "req123456789012345678", kind: "vault", raw: true },
        fetchSpy,
      ),
    ).toEqual({ ok: true });
    expect(seen[0].url).toBe("https://api.telegram.org/bot123:abc/sendMessage");
    expect(seen[0].chatId).toBe("987654");
    expect(seen[0].hasSignal).toBe(true);
    expect(seen[0].text).toContain("[RAW]");

    expect(
      await sendApprovalPing(
        fakeConfig,
        { traceId: "tr2", agentId: "agent-alpha", tags: [], requestId: "req223456789012345678", kind: "inbox_raw", itemCount: 2 },
        fetchSpy,
      ),
    ).toEqual({ ok: true });
    expect(seen[1].text).toContain("🔓 agent-alpha requests raw inbox access (2 items)");
  });

  it("propagates non-abort GateDO failures in handleMcp instead of returning 499", async () => {
    await setupVault();
    const stub = getGateStub();
    const created = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "5xx test",
      tags: [],
      includeRaw: false,
    });
    if (!created.ok) throw new Error("expected ok");

    const failingStub = {
      isAgentsEnabled: () => stub.isAgentsEnabled(),
      fetch: vi.fn(async () => {
        throw new Error("DO internal crash");
      }),
    };
    const brokenEnv: Env = {
      ...typedEnv,
      GATE_DO: {
        idFromName: (name: string) => typedEnv.GATE_DO.idFromName(name),
        get: () => failingStub as unknown as DurableObjectStub<GateDO>,
      } as unknown as DurableObjectNamespace<GateDO>,
    };

    const req = new Request("https://gate.example.com/mcp", {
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
          arguments: { request_id: created.requestId, wait_seconds: 5 },
        },
      }),
    });
    await expect(handleMcp(req, brokenEnv, makeCtx(), "trace-5xx")).rejects.toThrow(
      "DO internal crash",
    );
  });

  it("rejects invalid itemKey length in commitRelease and leaves no RAM release", async () => {
    await setupVault();
    const stub = getGateStub();
    const created = await stub.createAccessRequest({
      kind: "vault",
      agentId: "agent-alpha",
      reason: "bad key len",
      tags: ["tax"],
      includeRaw: true,
    });
    if (!created.ok) throw new Error("expected ok");

    const res = await stub.commitRelease({
      requestId: created.requestId,
      kind: "vault",
      releaseMode: "raw",
      items: [
        {
          id: "some-id",
          kind: "email",
          date: new Date().toISOString(),
          ingested_at: new Date().toISOString(),
          tags: ["tax"],
          sender: "a@b.example",
          subject: "Bad",
          markdown: "md",
          has_html: false,
          attachments: [],
          downloadable_specs: [],
          itemKeyB64Url: toBase64Url(new Uint8Array(16)),
        },
      ],
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.errorCode).toBe("invalid_item_key");

    const releaseExists = await runInDurableObject(stub, async (inst) => {
      return (inst as unknown as { releases: Map<string, unknown> }).releases.has(created.requestId);
    });
    expect(releaseExists).toBe(false);
  });
});
