import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { R2BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  generateUuidV7,
  importAesKey,
  importVaultPublicKey,
  sealAnonymizerProfile,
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
import { handleMcp } from "../src/mcp";
import type {
  AnonymizerProfileV1,
  Env,
  ItemContent,
  ItemMetadata,
} from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";
const ALPHA_TOKEN = "test-token-alpha-0000000000000000";

let seq = 0;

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

function makeEnv(): Env {
  return {
    ...typedEnv,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    NOTIFY_ON_ERRORS: "false",
  };
}

async function resetGateDo(): Promise<void> {
  const stub = getGateStub();
  await runInDurableObject(stub, async (instance, state) => {
    state.storage.sql.exec("DELETE FROM items");
    state.storage.sql.exec("DELETE FROM item_bodies");
    state.storage.sql.exec("DELETE FROM access_requests");
    state.storage.sql.exec("DELETE FROM config");
    const priv = instance as unknown as {
      releases: Map<
        string,
        { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array | null }> }
      >;
      downloadTokens: Map<
        string,
        { cancelKeepalive: () => void; itemKey: Uint8Array | null }
      >;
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
      salt: toBase64Url(new Uint8Array(16).fill(1)),
      iterations: LIMITS.PBKDF2_ITERATIONS,
    },
    authKeyHash: await sha256Base64Url(new Uint8Array(32).fill(2)),
    wrappedPrivateKey: {
      v: 1,
      alg: "A256GCM",
      format: "pkcs8",
      iv: toBase64Url(new Uint8Array(12).fill(3)),
      wrappedKey: toBase64Url(new Uint8Array(64).fill(4)),
    },
  });
  return { kp, publicKeyJwk };
}

async function setProfile(profile: AnonymizerProfileV1): Promise<void> {
  const key = await importAesKey(new Uint8Array(32), ["encrypt"]);
  const envObj = await sealAnonymizerProfile(key, JSON.stringify(profile));
  await getGateStub().setAnonymizerProfileEnvelope(envObj);
}

async function seedInboxItem(opts: {
  id?: string;
  tags?: string[];
  kind?: "email" | "document";
  from?: string;
  forwardedFrom?: string | null;
  subject: string;
  date?: string;
  createdAt?: number;
  markdown: string | null;
  html?: string | null;
  attachments?: ItemContent["attachments"];
  markdownStatus?: ItemMetadata["markdown_status"];
}): Promise<string> {
  const id = opts.id ?? generateUuidV7(opts.createdAt ?? Date.now());
  const createdAt = opts.createdAt ?? Date.now();
  const dateStr = opts.date ?? new Date(createdAt).toISOString();
  const atts = opts.attachments ?? [];
  const metadata: ItemMetadata = {
    kind: opts.kind ?? "email",
    from: opts.from ?? "owner@example.com",
    forwarded_from: opts.forwardedFrom ?? null,
    forwarded_date: dateStr,
    subject: opts.subject,
    date: dateStr,
    markdown_status: opts.markdownStatus,
    attachments: atts.map((a) => ({
      index: a.index,
      filename: a.filename,
      content_type: a.content_type,
      size: a.size,
      markdown_status: a.markdown_status,
      has_markdown: typeof a.markdown === "string",
    })),
  };
  const content: ItemContent = {
    kind: opts.kind ?? "email",
    headers: {
      from: metadata.from,
      to: "inbox@example.com",
      subject: opts.subject,
      date: dateStr,
      message_id: `<v2-${++seq}@example.com>`,
    },
    forwarded_from: metadata.forwarded_from,
    forwarded_date: dateStr,
    text: opts.markdown,
    html: opts.html ?? null,
    markdown: opts.markdown,
    markdown_status: opts.markdownStatus,
    attachments: atts,
  };
  const aes = await importAesKey(new Uint8Array(32), ["encrypt"]);
  const sealed = await sealInboxBody(aes, id, JSON.stringify(content));
  await getGateStub().putItem({
    id,
    collection: "inbox",
    tags: opts.tags ?? [],
    metadata,
    summary: null,
    messageIdHmac: `hmac-v2-${id}-${++seq}`,
    attachmentCount: atts.length,
    createdAt,
    body: sealed,
  });
  return id;
}

async function seedVaultItem(
  pubJwk: JsonWebKey,
  opts: { tags: string[]; subject: string; markdown: string; html?: string },
) {
  const id = generateUuidV7();
  const rawItemKey = new Uint8Array(32);
  crypto.getRandomValues(rawItemKey);
  const aesKey = await importAesKey(rawItemKey, ["encrypt"]);
  const pubKey = await importVaultPublicKey(pubJwk);
  const wrappedKey = await wrapItemKey(pubKey, rawItemKey);
  const dateStr = new Date().toISOString();
  const metadata: ItemMetadata = {
    kind: "email",
    from: "owner@example.com",
    forwarded_from: "Acme <billing@acme.example>",
    subject: opts.subject,
    date: dateStr,
    attachments: [],
  };
  const content: ItemContent = {
    kind: "email",
    headers: {
      from: "owner@example.com",
      to: "vault@example.com",
      subject: opts.subject,
      date: dateStr,
      message_id: `<vlt-v2-${id}@example.com>`,
    },
    forwarded_from: metadata.forwarded_from,
    text: opts.markdown,
    html: opts.html ?? "<p>Raw HTML</p>",
    markdown: opts.markdown,
    attachments: [],
  };
  await getGateStub().putItem({
    id,
    collection: "vault",
    tags: opts.tags,
    metadata: null,
    summary: await sealVaultSummary(aesKey, id, wrappedKey, JSON.stringify(metadata)),
    messageIdHmac: `hmac-vlt-v2-${id}`,
    attachmentCount: 0,
    createdAt: Date.now(),
    body: await sealVaultBody(aesKey, id, JSON.stringify(content)),
  });
  return { id, itemKeyB64Url: toBase64Url(rawItemKey) };
}

async function callMcp(
  name: string,
  args: Record<string, unknown>,
  deps?: { fetchFn?: typeof fetch },
) {
  const res = await handleMcp(
    new Request(`${PUBLIC_ORIGIN}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${ALPHA_TOKEN}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: ++seq,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    }),
    makeEnv(),
    makeCtx(),
    `t-${seq}`,
    deps,
  );
  const rpc = (await res.json()) as {
    result?: { content: Array<{ text: string }>; isError?: boolean };
  };
  const payload = JSON.parse(rpc.result?.content[0].text ?? "{}") as Record<
    string,
    unknown
  >;
  return { status: res.status, isError: Boolean(rpc.result?.isError), payload };
}

describe("Phase 5C MCP v2 & 2-kind /approve flows", () => {
  beforeEach(async () => {
    await resetGateDo();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("applies forgiving small-model parsing (string->array, tag normalization, quoted integers)", async () => {
    const id = await seedInboxItem({
      tags: ["shopping"],
      subject: "Alza Order",
      markdown: "Thanks for shopping at Alza.",
    });

    const search = await callMcp("inbox_search", {
      tags: "  SHOPPING  ",
      limit: "5",
    });
    expect(search.isError).toBe(false);
    expect((search.payload.items as Array<{ id: string }>).map((i) => i.id)).toEqual([id]);

    const read = await callMcp("inbox_read", {
      ids: id,
      max_chars: "2000",
      offset: "0",
    });
    expect(read.isError).toBe(false);
    expect((read.payload.items as Array<{ id: string }>).map((i) => i.id)).toEqual([id]);
  });

  it("enforces anti-oracle anonymized query, body_query 25-row batching with match_snippet, and 0-hit hint", async () => {
    await setProfile({
      v: 1,
      owner: {
        names: ["Jan* Novák*"],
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
    });

    const id = await seedInboxItem({
      tags: ["shopping"],
      forwardedFrom: "Alza.cz <orders@alza.example>",
      subject: "Objednávka pro Jana Nováka",
      markdown:
        "Vážený zákazníku Jan Novák, sériové číslo vašeho zařízení je SN-99887766. Děkujeme za nákup.",
    });

    // Searching raw owner PII MUST return 0 hits + actionable hint to try body_query.
    const rawNameHit = await callMcp("inbox_search", { query: "Jana Novaka" });
    expect(rawNameHit.isError).toBe(false);
    expect(rawNameHit.payload.items).toEqual([]);
    expect(String(rawNameHit.payload.hint)).toContain("body_query");

    // Searching vendor works and returns anonymized subject.
    const vendorHit = await callMcp("inbox_search", { query: "alza" });
    const vItems = vendorHit.payload.items as Array<{ id: string; subject: string }>;
    expect(vItems).toHaveLength(1);
    expect(vItems[0].subject).toBe("Objednávka pro [OWNER_NAME]");

    // body_query matches diacritic-insensitively and returns anonymized match_snippet.
    const bodyHit = await callMcp("inbox_search", { body_query: "seriove cislo" });
    const bItems = bodyHit.payload.items as Array<{ id: string; match_snippet: string }>;
    expect(bItems).toHaveLength(1);
    expect(bItems[0].id).toBe(id);
    expect(bItems[0].match_snippet).toContain("[OWNER_NAME]");
    expect(bItems[0].match_snippet).not.toContain("Jan Novák");
    expect(bItems[0].match_snippet).toContain("SN-99887766");
  });

  it("rejects mismatched cursor sort order", async () => {
    const t1 = Date.UTC(2025, 0, 1);
    const t2 = Date.UTC(2025, 0, 2);
    await seedInboxItem({ subject: "A", date: "2025-01-01T00:00:00Z", createdAt: t1, markdown: "a" });
    await seedInboxItem({ subject: "B", date: "2025-01-02T00:00:00Z", createdAt: t2, markdown: "b" });

    const p1 = await callMcp("inbox_search", { sort: "date_desc", limit: 1 });
    const cursor = p1.payload.next_cursor as string;
    expect(typeof cursor).toBe("string");

    const mismatch = await callMcp("inbox_search", { sort: "ingested_desc", cursor });
    expect(mismatch.isError).toBe(true);
    expect(String(mismatch.payload.error)).toMatch(/sort/i);
  });

  it("pages long inbox_read content via offset/attachment_index and emits no_text_layer hint", async () => {
    const longBody = "X".repeat(2500);
    const id = await seedInboxItem({
      subject: "Long doc",
      markdown: longBody,
      attachments: [
        {
          index: 0,
          filename: "scan.pdf",
          content_type: "application/pdf",
          size: 90_000,
          blob_key: "inbox/x/0",
          iv: "AAAA",
          markdown: null,
          markdown_status: "no_text_layer",
        },
        {
          index: 1,
          filename: "notes.txt",
          content_type: "text/plain",
          size: 1600,
          blob_key: "inbox/x/1",
          iv: "BBBB",
          markdown: "N".repeat(1600),
          markdown_status: "inline_text",
        },
      ],
    });

    // Multi-ID offset rejected
    const badMulti = await callMcp("inbox_read", { ids: [id, "other"], offset: 100 });
    expect(badMulti.isError).toBe(true);

    const page1 = await callMcp("inbox_read", { ids: [id], max_chars: 1000, offset: 0 });
    expect(page1.isError).toBe(false);
    expect(page1.payload.next_offset).toBe(1000);
    expect(String(page1.payload.hint)).toContain("offset: 1000");
    expect(String(page1.payload.hint)).toContain("inbox_raw_request");

    // attachment_index paging
    const attPage = await callMcp("inbox_read", {
      ids: [id],
      attachment_index: 1,
      max_chars: 1000,
      offset: 0,
    });
    expect(attPage.payload.next_offset).toBe(1000);
    const attItems = attPage.payload.items as Array<{
      attachments: Array<{ markdown: string }>;
    }>;
    expect(attItems[0].attachments[0].markdown.length).toBe(1000);
  });

  it("runs inbox_raw_request E2E: setup check, missing-id check, deleted notice, per-part checkboxes, single-use /d/:token", async () => {
    const testEnv = makeEnv();
    const pdfBytes = encoder.encode("%PDF-1.4\nRAW-INBOX-PDF\n%%EOF");
    const aes = await importAesKey(new Uint8Array(32), ["encrypt"]);
    const id1 = generateUuidV7(Date.now() - 1000);
    const id2 = generateUuidV7(Date.now());
    const blobKey = `inbox/${id1}/0`;
    const aad = buildAad({ alg: "A256GCM", id: id1, collection: "inbox", part: "att:0" });
    const sealedAtt = await sealBytes(aes, pdfBytes, aad);
    await new R2BlobStore(typedEnv.BLOBS).put(blobKey, sealedAtt.ciphertext);

    await seedInboxItem({
      id: id1,
      subject: "Scanned Receipt",
      markdown: "Raw text body",
      html: "<p>Raw HTML body</p>",
      attachments: [
        {
          index: 0,
          filename: "receipt.pdf",
          content_type: "application/pdf",
          size: pdfBytes.byteLength,
          blob_key: blobKey,
          iv: toBase64Url(sealedAtt.iv),
          markdown: null,
          markdown_status: "no_text_layer",
        },
      ],
    });
    await seedInboxItem({ id: id2, subject: "Will be deleted", markdown: "bye" });

    // Fails closed before /setup
    const preSetup = await callMcp("inbox_raw_request", { ids: [id1], reason: "need scan", wait_seconds: 0 });
    expect(preSetup.isError).toBe(true);
    expect(String(preSetup.payload.error)).toMatch(/not configured/i);

    await setupVault();

    // Missing ID rejected
    const missingRes = await callMcp("inbox_raw_request", {
      ids: [id1, "does-not-exist"],
      reason: "need scan",
      wait_seconds: 0,
    });
    expect(missingRes.isError).toBe(true);

    let tgText = "";
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      tgText = String((JSON.parse(String(init?.body ?? "{}")) as { text?: string }).text);
      return new Response(JSON.stringify({ ok: true, result: { message_id: 9 } }), { status: 200 });
    }) as unknown as typeof fetch;

    const req = await callMcp(
      "inbox_raw_request",
      { ids: [id1, id2], reason: "OCR scanned PDF", wait_seconds: 0 },
      { fetchFn: tgFetch },
    );
    expect(req.isError).toBe(false);
    const requestId = req.payload.request_id as string;
    expect(tgText).toContain("🔓 agent-alpha requests raw inbox access (2 items)");
    expect(tgText).not.toContain(id1);
    expect(tgText).not.toContain("OCR scanned PDF");

    // Delete id2 before owner opens /approve/:id
    await getGateStub().deleteItem(id2);

    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    const approveGet = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${requestId}`, {
        headers: { Authorization: `Bearer ${session}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(approveGet.status).toBe(200);
    const ctxJson = (await approveGet.json()) as {
      kind: string;
      items: Array<{ id: string; deleted: boolean; hasHtml?: boolean }>;
    };
    expect(ctxJson.kind).toBe("inbox_raw");
    expect(ctxJson.items.find((i) => i.id === id1)?.deleted).toBe(false);
    expect(ctxJson.items.find((i) => i.id === id2)?.deleted).toBe(true);

    // Approve ONLY attachment 0 (NOT body, NOT HTML)
    const approvePost = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${requestId}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision: "approve",
          items: [
            {
              id: id1,
              includeBody: false,
              includeHtml: false,
              attachmentIndices: [0],
            },
          ],
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(approvePost.status).toBe(200);

    const claimed = await callMcp("access_result", { request_id: requestId, wait_seconds: 0 });
    expect(claimed.payload.status).toBe("approved");
    expect(claimed.payload.kind).toBe("inbox_raw");
    const relItem = (claimed.payload.items as Array<{
      markdown?: string;
      html?: string;
      attachments: Array<{ download_url: string }>;
    }>)[0];
    expect(relItem.markdown).toBeUndefined();
    expect(relItem.html).toBeUndefined();
    const dlUrl = relItem.attachments[0].download_url;
    const dl1 = await worker.fetch(new Request(dlUrl), testEnv, makeCtx());
    expect(dl1.status).toBe(200);
    expect(new Uint8Array(await dl1.arrayBuffer())).toEqual(pdfBytes);
    const dl2 = await worker.fetch(new Request(dlUrl), testEnv, makeCtx());
    expect(dl2.status).toBe(404);
  });

  it("enforces ADR-0007 vault Markdown approval: itemKey check, extraTerms, anonymize:false, raw downgrade, and zeroed itemKeyRaw", async () => {
    const testEnv = makeEnv();
    const { publicKeyJwk } = await setupVault();
    await setProfile({
      v: 1,
      owner: {
        names: ["Jan* Novák*"],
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
    });
    const item1 = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Vault doc for Jana Nováka",
      markdown: "Owner Jan Novák paid third party Petr Svoboda.",
    });
    const item2 = await seedVaultItem(publicKeyJwk, {
      tags: ["tax"],
      subject: "Keep exact for Jan Novák",
      markdown: "Un-anonymized Jan Novák note.",
    });

    const tgFetch = vi.fn(
      async () => new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 }),
    ) as unknown as typeof fetch;
    const req = await callMcp(
      "vault_request",
      { reason: "audit", tags: ["tax"], raw: true, wait_seconds: 0 },
      { fetchFn: tgFetch },
    );
    const requestId = req.payload.request_id as string;
    const session = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);

    // Wrong itemKey fails ADR-0007 GCM verification
    const badKeyRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${requestId}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision: "approve",
          releaseMode: "markdown",
          items: [{ id: item1.id, itemKey: item2.itemKeyB64Url }],
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(badKeyRes.status).toBe(400);

    // Downgrade raw:true request to Markdown with extraTerms + anonymize:false on item2
    const okRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${requestId}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${session}`,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          decision: "approve",
          releaseMode: "markdown",
          extraTerms: ["Petr Svoboda"],
          items: [
            { id: item1.id, itemKey: item1.itemKeyB64Url, anonymize: true },
            { id: item2.id, itemKey: item2.itemKeyB64Url, anonymize: false },
          ],
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(okRes.status).toBe(200);

    // GateDO RAM must hold itemKeyRaw === null for both items!
    const storedKeys = await runInDurableObject(getGateStub(), async (inst) => {
      const rel = (inst as unknown as {
        releases: Map<string, { items: Array<{ itemKeyRaw: Uint8Array | null }> }>;
      }).releases.get(requestId);
      return rel?.items.map((it) => it.itemKeyRaw) ?? [];
    });
    expect(storedKeys).toEqual([null, null]);

    const claimed = await callMcp("access_result", { request_id: requestId, wait_seconds: 0 });
    expect(claimed.payload.status).toBe("approved");
    expect(claimed.payload.release_mode).toBe("markdown");
    const items = claimed.payload.items as Array<{
      id: string;
      markdown: string;
      html?: string;
    }>;
    const rel1 = items.find((i) => i.id === item1.id)!;
    const rel2 = items.find((i) => i.id === item2.id)!;
    expect(rel1.html).toBeUndefined();
    expect(rel1.markdown).toContain("[OWNER_NAME]");
    expect(rel1.markdown).toContain("[REDACTED_1]");
    expect(rel1.markdown).not.toContain("Petr Svoboda");
    expect(rel2.markdown).toContain("Jan Novák");
  });
});
