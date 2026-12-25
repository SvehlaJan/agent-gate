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
      releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array }> }>;
      downloadTokens: Map<string, { cancelKeepalive: () => void; itemKey: Uint8Array | null }>;
      waiters: Map<string, Set<() => void>>;
      requestCreations: Map<string, number[]>;
      authFailures: Map<string, unknown>;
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
    expect(String(ok.payload.next_action)).toContain("vault_result");

    expect(sentTelegramBodies).toHaveLength(1);
    const tg = sentTelegramBodies[0].body;
    expect(tg.parse_mode).toBeUndefined();
    expect(tg.link_preview_options).toEqual({ is_disabled: true });
    expect(String(tg.text)).toContain("agent-alpha");
    expect(String(tg.text)).toContain("[tags: tax, invoice]");
    expect(String(tg.text)).toContain(`/approve/${ok.payload.request_id}`);
    expect(String(tg.text)).not.toContain(secretReason);
  });

  it("enforces caps: 3 pending per agent, 6 global pending, and 20 per agent per hour", async () => {
    await setupVault();
    const stub = getGateStub();
    const t0 = 1_800_000_000_000;

    // 3 pending for agent-alpha -> 4th blocked
    for (let i = 0; i < LIMITS.MAX_PENDING_PER_AGENT; i++) {
      const r = await stub.createAccessRequest({
        agentId: "agent-alpha",
        reason: `r${i}`,
        tags: [],
        includeHtml: false,
        nowMs: t0,
      });
      expect(r.ok).toBe(true);
    }
    const alpha4 = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "r4",
      tags: [],
      includeHtml: false,
      nowMs: t0,
    });
    expect(alpha4.ok).toBe(false);
    if (!alpha4.ok) expect(alpha4.errorCode).toBe("too_many_pending_agent");

    // 3 pending for agent-beta -> global = 6 -> agent-gamma blocked
    for (let i = 0; i < LIMITS.MAX_PENDING_PER_AGENT; i++) {
      const r = await stub.createAccessRequest({
        agentId: "agent-beta",
        reason: `b${i}`,
        tags: [],
        includeHtml: false,
        nowMs: t0,
      });
      expect(r.ok).toBe(true);
    }
    const gamma = await stub.createAccessRequest({
      agentId: "agent-gamma",
      reason: "g1",
      tags: [],
      includeHtml: false,
      nowMs: t0,
    });
    expect(gamma.ok).toBe(false);
    if (!gamma.ok) expect(gamma.errorCode).toBe("too_many_pending_global");

    // 20/hour creation cap (simulate 20 recent requests for agent-delta with no pending rows)
    await runInDurableObject(stub, async (inst) => {
      const map = (inst as unknown as { requestCreations: Map<string, number[]> })
        .requestCreations;
      map.set(
        "agent-delta",
        Array.from({ length: LIMITS.MAX_REQUESTS_PER_AGENT_HOUR }, () => t0 - 1000),
      );
    });
    // Free 1 global slot by expiring one pending row.
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec("DELETE FROM access_requests WHERE agent_id = 'agent-beta'");
    });
    const delta = await stub.createAccessRequest({
      agentId: "agent-delta",
      reason: "d1",
      tags: [],
      includeHtml: false,
      nowMs: t0,
    });
    expect(delta.ok).toBe(false);
    if (!delta.ok) expect(delta.errorCode).toBe("rate_limited_agent");
  });

  it("validates approve payloads, allows off-tag override, paginates context, and rejects inbox IDs", async () => {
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

    // getVaultItemBody rejects inbox IDs.
    expect(await stub.getVaultItemBody(inboxId)).toBeNull();
    expect(await stub.getVaultItemBody(taxItem.id)).not.toBeNull();

    const created = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "need tax doc",
      tags: ["tax"],
      includeHtml: false,
    });
    if (!created.ok) throw new Error("expected ok");

    // Default filter shows only tax; all=true shows both.
    const ctxFiltered = await stub.getApproveContext({ requestId: created.requestId });
    expect(ctxFiltered.status).toBe("ok");
    if (ctxFiltered.status === "ok") {
      expect(ctxFiltered.items.map((i) => i.id)).toEqual([taxItem.id]);
    }
    const ctxAll = await stub.getApproveContext({
      requestId: created.requestId,
      all: true,
    });
    expect(ctxAll.status).toBe("ok");
    if (ctxAll.status === "ok") {
      expect(ctxAll.items).toHaveLength(2);
    }

    // Rejects empty, duplicates, > 50, inbox ID, wrong key.
    expect(
      (await stub.submitDecision({ requestId: created.requestId, decision: "approve", items: [] }))
        .ok,
    ).toBe(false);
    expect(
      (
        await stub.submitDecision({
          requestId: created.requestId,
          decision: "approve",
          items: [
            { id: taxItem.id, itemKey: taxItem.itemKeyB64Url },
            { id: taxItem.id, itemKey: taxItem.itemKeyB64Url },
          ],
        })
      ).ok,
    ).toBe(false);
    const fiftyOne = Array.from({ length: LIMITS.MAX_RELEASE_ITEMS + 1 }, (_, i) => ({
      id: `id-${i}`,
      itemKey: taxItem.itemKeyB64Url,
    }));
    expect(
      (
        await stub.submitDecision({
          requestId: created.requestId,
          decision: "approve",
          items: fiftyOne,
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await stub.submitDecision({
          requestId: created.requestId,
          decision: "approve",
          items: [{ id: inboxId, itemKey: taxItem.itemKeyB64Url }],
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await stub.submitDecision({
          requestId: created.requestId,
          decision: "approve",
          items: [{ id: taxItem.id, itemKey: medicalItem.itemKeyB64Url }],
        })
      ).ok,
    ).toBe(false);

    // Off-tag vault override succeeds!
    const approveOffTag = await stub.submitDecision({
      requestId: created.requestId,
      decision: "approve",
      items: [{ id: medicalItem.id, itemKey: medicalItem.itemKeyB64Url }],
    });
    expect(approveOffTag).toEqual({ ok: true, decision: "approved", itemCount: 1 });

    // Already-resolved request returns 410.
    const dupDecision = await stub.submitDecision({
      requestId: created.requestId,
      decision: "deny",
    });
    expect(dupDecision.ok).toBe(false);
    if (!dupDecision.ok) expect(dupDecision.status).toBe(410);
  });

  it("handles > 2 MB release rejection, deny waking waiters, and cross-agent not_found", async () => {
    const { publicKeyJwk } = await setupVault();
    const bigItem = await seedVaultItem(publicKeyJwk, {
      tags: ["big"],
      subject: "Huge text",
      text: "x".repeat(LIMITS.MAX_RELEASE_TEXT_BYTES + 100),
    });
    const stub = getGateStub();

    const r1 = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "big",
      tags: ["big"],
      includeHtml: false,
    });
    if (!r1.ok) throw new Error("expected ok");
    const bigReject = await stub.submitDecision({
      requestId: r1.requestId,
      decision: "approve",
      items: [{ id: bigItem.id, itemKey: bigItem.itemKeyB64Url }],
    });
    expect(bigReject.ok).toBe(false);
    if (!bigReject.ok) expect(bigReject.errorCode).toBe("release_too_large");

    // Cross-agent gets not_found.
    const cross = await callMcpTool(
      "vault_result",
      { request_id: r1.requestId, wait_seconds: 0 },
      { token: BETA_TOKEN },
    );
    expect(cross.payload).toEqual({ status: "not_found" });

    // Deny wakes active long-poll immediately.
    const waitPromise = callMcpTool("vault_result", {
      request_id: r1.requestId,
      wait_seconds: 20,
    });
    await new Promise((r) => setTimeout(r, 40));
    await stub.submitDecision({ requestId: r1.requestId, decision: "deny" });
    const waitRes = await waitPromise;
    expect(waitRes.payload).toEqual({ status: "denied" });
  });

  it("does not trigger firstReadAt on aborted long-poll, enforces 30s redelivery grace, and serves single-use vault PDF", async () => {
    const { publicKeyJwk } = await setupVault();
    const pdfBytes = encoder.encode("%PDF-1.7\nVault Invoice #99\n%%EOF");
    const icsBytes = encoder.encode("BEGIN:VCALENDAR\nVERSION:2.0\nEND:VCALENDAR");
    const item = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Invoice 99",
      text: "A".repeat(250),
      html: "<p>Full HTML invoice 99</p>",
      attachments: [
        { filename: "event.ics", contentType: "text/calendar", data: icsBytes },
        { filename: "invoice.pdf", contentType: "application/pdf", data: pdfBytes },
      ],
    });
    const stub = getGateStub();

    const created = await callMcpTool(
      "vault_request",
      { reason: "need invoice", tags: ["tax"], wait_seconds: 0 },
      { fetchFn: mockTgFetch },
    );
    const requestId = created.payload.request_id as string;

    // Start a long-poll and abort before approval.
    const abortCtrl = new AbortController();
    const abortedWait = callMcpTool(
      "vault_result",
      { request_id: requestId, wait_seconds: 20 },
      { signal: abortCtrl.signal },
    );
    await new Promise((r) => setTimeout(r, 30));
    abortCtrl.abort();
    const abortedRes = await abortedWait;
    expect(abortedRes.status).toBe(499);

    // Approve now; verify firstReadAt is still null!
    const approved = await stub.submitDecision({
      requestId,
      decision: "approve",
      items: [{ id: item.id, itemKey: item.itemKeyB64Url }],
    });
    expect(approved).toEqual({ ok: true, decision: "approved", itemCount: 1 });

    const firstReadCheck = await runInDurableObject(stub, async (inst) => {
      const rel = (inst as unknown as { releases: Map<string, { firstReadAt: number | null }> }).releases.get(requestId);
      return rel?.firstReadAt ?? null;
    });
    expect(firstReadCheck).toBeNull();

    // First real claim: inline .ics, HTML omitted (has_html: true), single-use PDF URL.
    const claim1 = await callMcpTool("vault_result", {
      request_id: requestId,
      wait_seconds: 0,
    });
    expect(claim1.payload.status).toBe("approved");
    const it1 = claim1.payload.items[0];
    expect(it1.has_html).toBe(true);
    expect(it1.content.html).toBeNull();
    expect(it1.inline_attachments).toHaveLength(1);
    expect(it1.inline_attachments[0].text).toContain("BEGIN:VCALENDAR");
    expect(it1.downloadable_attachments).toHaveLength(1);
    const pdfUrl = it1.downloadable_attachments[0].download_url as string;
    const pdfToken = new URL(pdfUrl).pathname.slice(3);

    // Fetch vault PDF once -> 200 + valid PDF + strict CSP + no-store; second fetch -> 404.
    const dl1 = await handleDownload(new Request(pdfUrl), pdfToken, typedEnv, "dl1");
    expect(dl1.status).toBe(200);
    expect(dl1.headers.get("Cache-Control")).toBe("no-store");
    expect(dl1.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
    expect(new Uint8Array(await dl1.arrayBuffer())).toEqual(pdfBytes);

    const dl2 = await handleDownload(new Request(pdfUrl), pdfToken, typedEnv, "dl2");
    expect(dl2.status).toBe(404);

    // Retry within 30 s grace window honors include_html: true without extending grace or re-minting burned URL.
    const claim2 = await callMcpTool("vault_result", {
      request_id: requestId,
      include_html: true,
      wait_seconds: 0,
    });
    expect(claim2.payload.status).toBe("approved");
    const it2 = claim2.payload.items[0];
    expect(it2.content.html).toBe("<p>Full HTML invoice 99</p>");
    expect(it2.downloadable_attachments[0].download_url).toBe(pdfUrl);

    // After 30 s grace window expires, release and SQLite row are wiped.
    const afterGrace = await stub.claimVaultResult({
      requestId,
      agentId: "agent-alpha",
      nowMs: Date.now() + LIMITS.REDELIVERY_GRACE_MS + 1000,
    });
    expect(afterGrace).toEqual({ status: "expired" });
    const afterGrace2 = await stub.claimVaultResult({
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

    // Simulate DO eviction: row says 'approved' but RAM releases map is empty.
    const evReq = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "evict",
      tags: [],
      includeHtml: false,
    });
    if (!evReq.ok) throw new Error("expected ok");
    await stub.submitDecision({
      requestId: evReq.requestId,
      decision: "approve",
      items: [{ id: item.id, itemKey: item.itemKeyB64Url }],
    });
    await runInDurableObject(stub, async (inst) => {
      const priv = inst as unknown as {
        releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array }> }>;
      };
      for (const [, r] of priv.releases) {
        for (const it of r.items) it.itemKeyRaw.fill(0);
        r.cancelKeepalive();
      }
      priv.releases.clear();
    });
    expect(
      await stub.claimVaultResult({ requestId: evReq.requestId, agentId: "agent-alpha" }),
    ).toEqual({ status: "expired" });

    // Kill Switch wakes active long-poll with 403.
    const ksReq = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "ks test",
      tags: [],
      includeHtml: false,
    });
    if (!ksReq.ok) throw new Error("expected ok");
    const waiter = callMcpTool("vault_result", {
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
    const res = await callMcpTool("vault_result", {
      request_id: `${sentinel} with spaces`,
      wait_seconds: 0,
    });
    spy.mockRestore();
    expect(res.isError).toBe(true);
    expect(logged.join("\n")).not.toContain(sentinel);
  });

  it("does not re-mint overflow or fatal-UTF-8 vault attachment URLs across grace retries", async () => {
    const { publicKeyJwk } = await setupVault();
    // Five 120 KB text files (600 KB total > 512 KB inline budget) + one invalid UTF-8 .txt file.
    const chunk = encoder.encode("A".repeat(120 * 1024));
    const badUtf8 = new Uint8Array([0xff, 0xfe, 0x00, 0x80]);
    const item = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Many text attachments",
      attachments: [
        { filename: "a0.txt", contentType: "text/plain", data: chunk },
        { filename: "a1.txt", contentType: "text/plain", data: chunk },
        { filename: "a2.txt", contentType: "text/plain", data: chunk },
        { filename: "a3.txt", contentType: "text/plain", data: chunk },
        { filename: "a4.txt", contentType: "text/plain", data: chunk },
        { filename: "bad-utf8.txt", contentType: "text/plain", data: badUtf8 },
      ],
    });
    const stub = getGateStub();
    const created = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "overflow test",
      tags: ["tax"],
      includeHtml: false,
    });
    if (!created.ok) throw new Error("expected ok");
    await stub.submitDecision({
      requestId: created.requestId,
      decision: "approve",
      items: [{ id: item.id, itemKey: item.itemKeyB64Url }],
    });

    const c1 = await callMcpTool("vault_result", {
      request_id: created.requestId,
      wait_seconds: 0,
    });
    expect(c1.payload.status).toBe("approved");
    const it1 = c1.payload.items[0];
    expect(it1.inline_attachments).toHaveLength(4);
    expect(it1.downloadable_attachments).toHaveLength(2);
    const urls1 = (
      it1.downloadable_attachments as Array<{ filename: string; download_url: string }>
    )
      .sort((a, b) => a.filename.localeCompare(b.filename));

    // Burn both URLs on first download.
    for (const u of urls1) {
      const tok = new URL(u.download_url).pathname.slice(3);
      const dl = await handleDownload(new Request(u.download_url), tok, typedEnv, "burn1");
      expect(dl.status).toBe(200);
    }

    // Retry within 30 s grace: exact same URLs returned, and both remain burned (404).
    const c2 = await callMcpTool("vault_result", {
      request_id: created.requestId,
      wait_seconds: 0,
    });
    expect(c2.payload.status).toBe("approved");
    const it2 = c2.payload.items[0];
    const urls2 = (
      it2.downloadable_attachments as Array<{ filename: string; download_url: string }>
    )
      .sort((a, b) => a.filename.localeCompare(b.filename));
    expect(urls2).toEqual(urls1);
    for (const u of urls2) {
      const tok = new URL(u.download_url).pathname.slice(3);
      const dl = await handleDownload(new Request(u.download_url), tok, typedEnv, "burn2");
      expect(dl.status).toBe(404);
    }
  });

  it("passes AbortSignal timeout and trims token/chatId in sendApprovalPing", async () => {
    let seenUrl = "";
    let seenChatId = "";
    let seenSignal: AbortSignal | null | undefined;
    const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      seenUrl = String(input);
      seenSignal = init?.signal;
      seenChatId = String((JSON.parse(String(init?.body ?? "{}")) as { chat_id?: string }).chat_id);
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

    const res = await sendApprovalPing(
      fakeConfig,
      { traceId: "tr1", agentId: "agent-alpha", tags: ["tax"], requestId: "req123456789012345678" },
      fetchSpy,
    );
    expect(res).toEqual({ ok: true });
    expect(seenUrl).toBe("https://api.telegram.org/bot123:abc/sendMessage");
    expect(seenChatId).toBe("987654");
    expect(seenSignal).toBeDefined();
    expect(seenSignal).not.toBeNull();
  });

  it("propagates non-abort GateDO failures in handleMcp instead of returning 499", async () => {
    await setupVault();
    const stub = getGateStub();
    const created = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "5xx test",
      tags: [],
      includeHtml: false,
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
          name: "vault_result",
          arguments: { request_id: created.requestId, wait_seconds: 5 },
        },
      }),
    });
    await expect(handleMcp(req, brokenEnv, makeCtx(), "trace-5xx")).rejects.toThrow(
      "DO internal crash",
    );
  });

  it("zeroes earlier item keys when a later item fails validation in submitDecision", async () => {
    const { publicKeyJwk } = await setupVault();
    const item1 = await seedVaultItem(publicKeyJwk, { tags: ["tax"], subject: "Good" });
    const item2 = await seedVaultItem(publicKeyJwk, { tags: ["tax"], subject: "Bad" });
    const stub = getGateStub();
    const created = await stub.createAccessRequest({
      agentId: "agent-alpha",
      reason: "partial fail",
      tags: ["tax"],
      includeHtml: false,
    });
    if (!created.ok) throw new Error("expected ok");

    const res = await stub.submitDecision({
      requestId: created.requestId,
      decision: "approve",
      items: [
        { id: item1.id, itemKey: item1.itemKeyB64Url },
        { id: item2.id, itemKey: item1.itemKeyB64Url }, // wrong key for item2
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
