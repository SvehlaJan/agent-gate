import { env, runInDurableObject } from "cloudflare:test";
import PostalMime, { type Email } from "postal-mime";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  fromBase64Url,
  openBytes,
  openVaultBody,
  openVaultSummary,
  sha256Base64Url,
  signSessionToken,
  toBase64Url,
} from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import { handleMcp } from "../src/mcp";
import type {
  Env,
  ItemContent,
  ItemMetadata,
  SealedPayload,
} from "../src/types";
import { handleWebRequest, type WebDeps } from "../src/web/routes";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...typedEnv,
    AI: undefined,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    NOTIFY_ON_ERRORS: "true",
    ...overrides,
  };
}

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

async function callWeb(
  request: Request,
  testEnv: Env,
  traceId: string,
  deps?: WebDeps,
): Promise<Response | null> {
  return handleWebRequest(request, new URL(request.url), testEnv, traceId, deps);
}

async function mintSession(secret: string): Promise<string> {
  return signSessionToken(secret, Date.now() + LIMITS.SESSION_TTL_MS);
}

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
}

async function resetGateDo(): Promise<void> {
  const stub = getGateStub();
  await runInDurableObject(stub, async (_instance, state) => {
    state.storage.sql.exec("DELETE FROM items");
    state.storage.sql.exec("DELETE FROM item_bodies");
    state.storage.sql.exec("DELETE FROM access_requests");
    state.storage.sql.exec("DELETE FROM config");
  });
}

class MemoryBlobStore implements BlobStore {
  readonly data = new Map<string, Uint8Array>();

  async put(key: string, bytes: Uint8Array): Promise<void> {
    this.data.set(key, bytes.slice());
  }
  async get(key: string): Promise<Uint8Array | null> {
    const v = this.data.get(key);
    return v ? v.slice() : null;
  }
  async delete(key: string): Promise<void> {
    this.data.delete(key);
  }
  async deleteMany(keys: string[]): Promise<void> {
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
  const fullPub = (await crypto.subtle.exportKey(
    "jwk",
    kp.publicKey,
  )) as JsonWebKey;
  const publicKeyJwk: JsonWebKey = {
    kty: "RSA",
    alg: "RSA-OAEP-256",
    n: fullPub.n,
    e: fullPub.e,
    key_ops: ["encrypt"],
    ext: true,
  };
  const salt = new Uint8Array(16).fill(1);
  const iv = new Uint8Array(12).fill(2);
  const wrappedKey = new Uint8Array(64).fill(3);
  const authKeyHash = await sha256Base64Url(new Uint8Array(32).fill(7));
  const stub = getGateStub();
  await stub.completeSetup({
    publicKeyJwk,
    kdfParams: {
      v: 1,
      alg: "PBKDF2-SHA256",
      salt: toBase64Url(salt),
      iterations: LIMITS.PBKDF2_ITERATIONS,
    },
    authKeyHash,
    wrappedPrivateKey: {
      v: 1,
      alg: "A256GCM",
      format: "pkcs8",
      iv: toBase64Url(iv),
      wrappedKey: toBase64Url(wrappedKey),
    },
  });
  return { privateKey: kp.privateKey, publicKeyJwk };
}

function buildEml(opts: {
  from?: string;
  to?: string;
  subject?: string;
  date?: string;
  messageId?: string | null;
  text?: string;
  pdfBytes?: Uint8Array;
  pdfName?: string;
}): string {
  const headers = [
    `From: ${opts.from ?? '"Acme Shop" <orders@acme.example>'}`,
    `To: ${opts.to ?? "owner@example.com"}`,
    `Subject: ${opts.subject ?? "Order Confirmation #42"}`,
    `Date: ${opts.date ?? "Wed, 10 May 2023 09:30:00 +0000"}`,
  ];
  if (opts.messageId !== null) {
    headers.push(`Message-ID: ${opts.messageId ?? "<order-42@acme.example>"}`);
  }
  if (!opts.pdfBytes) {
    return [
      ...headers,
      "MIME-Version: 1.0",
      'Content-Type: text/plain; charset="utf-8"',
      "",
      opts.text ?? "Thank you for your purchase!",
      "",
    ].join("\r\n");
  }
  const boundary = "----=_ImportTestBoundary_1234";
  const b64 = Buffer.from(opts.pdfBytes).toString("base64");
  return [
    ...headers,
    "MIME-Version: 1.0",
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    'Content-Type: text/plain; charset="utf-8"',
    "",
    opts.text ?? "Invoice attached.",
    `--${boundary}`,
    `Content-Type: application/pdf; name="${opts.pdfName ?? "invoice.pdf"}"`,
    `Content-Disposition: attachment; filename="${opts.pdfName ?? "invoice.pdf"}"`,
    "Content-Transfer-Encoding: base64",
    "",
    b64,
    `--${boundary}--`,
    "",
  ].join("\r\n");
}

async function importRequest(params: {
  query?: string;
  body?: BodyInit | null;
  method?: string;
  token?: string | null;
  origin?: string | null;
  contentType?: string | null;
  extraHeaders?: Record<string, string>;
  testEnv?: Env;
  blobStore?: BlobStore;
  fetchFn?: typeof fetch;
}): Promise<Response> {
  const headers = new Headers(params.extraHeaders);
  if (params.token !== null && params.token !== undefined) {
    headers.set("Authorization", `Bearer ${params.token}`);
  }
  if (params.origin !== null) {
    headers.set("Origin", params.origin ?? PUBLIC_ORIGIN);
  }
  if (params.contentType !== null) {
    headers.set("Content-Type", params.contentType ?? "message/rfc822");
  }
  const req = new Request(
    `${PUBLIC_ORIGIN}/api/import/eml${params.query ?? "?collection=inbox"}`,
    {
      method: params.method ?? "POST",
      headers,
      body: params.method === "GET" ? undefined : params.body,
    },
  );
  const res = await callWeb(req, params.testEnv ?? makeEnv(), "traceimp", {
    blobStore: params.blobStore,
    fetchFn: params.fetchFn,
  });
  expect(res).not.toBeNull();
  return res!;
}

async function mcpCall(
  toolName: string,
  args: Record<string, unknown>,
  testEnv: Env,
) {
  const req = new Request(`${PUBLIC_ORIGIN}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer test-token-alpha-0000000000000000",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: toolName, arguments: args },
    }),
  });
  const res = await handleMcp(req, testEnv, makeCtx(), "tracemcp");
  expect(res.status).toBe(200);
  const json = (await res.json()) as {
    result: { content: Array<{ text: string }> };
  };
  return JSON.parse(json.result.content[0].text);
}

beforeEach(async () => {
  await resetGateDo();
  vi.restoreAllMocks();
});

describe("POST /api/import/eml guards", () => {
  it("enforces method, origin, Content-Type, session, query params, empty body, and size caps", async () => {
    const testEnv = makeEnv();
    const token = await mintSession(testEnv.SESSION_SECRET);
    const eml = buildEml({});

    const getRes = await importRequest({ method: "GET", token, testEnv });
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("Allow")).toBe("POST");

    const originRes = await importRequest({
      origin: "https://evil.example",
      token,
      body: eml,
      testEnv,
    });
    expect(originRes.status).toBe(403);

    const ctJson = await importRequest({
      contentType: "application/json",
      token,
      body: eml,
      testEnv,
    });
    expect(ctJson.status).toBe(415);

    const ctPlain = await importRequest({
      contentType: "text/plain",
      token,
      body: eml,
      testEnv,
    });
    expect(ctPlain.status).toBe(415);

    const noAuth = await importRequest({ token: null, body: eml, testEnv });
    expect(noAuth.status).toBe(401);

    const badAuth = await importRequest({ token: "bad.token", body: eml, testEnv });
    expect(badAuth.status).toBe(401);

    const badCol = await importRequest({
      query: "?collection=other",
      token,
      body: eml,
      testEnv,
    });
    expect(badCol.status).toBe(400);

    const badQuery = await importRequest({
      query: "?collection=inbox&extra=1",
      token,
      body: eml,
      testEnv,
    });
    expect(badQuery.status).toBe(400);

    const badTag = await importRequest({
      query: "?collection=inbox&tags=ok,INVALID_TAG!",
      token,
      body: eml,
      testEnv,
    });
    expect(badTag.status).toBe(400);

    const tooManyTags = await importRequest({
      query: "?collection=inbox&tags=t1,t2,t3,t4,t5,t6",
      token,
      body: eml,
      testEnv,
    });
    expect(tooManyTags.status).toBe(400);

    const emptyRes = await importRequest({ token, body: "", testEnv });
    expect(emptyRes.status).toBe(400);

    // Content-Length > maxRawEmailBytes (configured low to test cleanly)
    const smallLimitEnv = makeEnv({ MAX_RAW_EMAIL_BYTES: "200" });
    const clOverRes = await importRequest({
      token,
      body: "x".repeat(250),
      extraHeaders: { "Content-Length": "250" },
      testEnv: smallLimitEnv,
    });
    expect(clOverRes.status).toBe(413);

    // Chunked stream > maxRawEmailBytes without Content-Length
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(120).fill(65));
        controller.enqueue(new Uint8Array(120).fill(66));
        controller.close();
      },
    });
    const streamOverRes = await importRequest({
      token,
      body: stream,
      testEnv: smallLimitEnv,
    });
    expect(streamOverRes.status).toBe(413);

    // Vault import before /setup returns 409
    const unconfiguredVault = await importRequest({
      query: "?collection=vault",
      token,
      body: eml,
      testEnv,
    });
    expect(unconfiguredVault.status).toBe(409);
    const uvJson = (await unconfiguredVault.json()) as { errorCode: string };
    expect(uvJson.errorCode).toBe("vault_not_configured");
  });
});

describe("POST /api/import/eml happy path, dedup, dates, logging & UI", () => {
  it("imports inbox .eml with display-name From, original date, and PDF attachment", async () => {
    const testEnv = makeEnv();
    const token = await mintSession(testEnv.SESSION_SECRET);
    const blobs = new MemoryBlobStore();
    const pdfBytes = encoder.encode("%PDF-1.4\nSample invoice content\n%%EOF");
    const eml = buildEml({
      from: '"Acme Shop" <orders@acme.example>',
      subject: "Purchase #9001",
      date: "Wed, 10 May 2023 09:30:00 +0000",
      messageId: "<acme-9001@acme.example>",
      pdfBytes,
      pdfName: "acme-9001.pdf",
    });

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const res = await importRequest({
      query: "?collection=inbox&tags=Acme,purchases,acme",
      token,
      body: eml,
      testEnv,
      blobStore: blobs,
    });
    expect(res.status).toBe(201);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const created = (await res.json()) as {
      status: string;
      id: string;
      collection: string;
      tags: string[];
      attachmentCount: number;
    };
    expect(created.status).toBe("imported");
    expect(created.collection).toBe("inbox");
    expect(created.tags).toEqual(["acme", "purchases"]);
    expect(created.attachmentCount).toBe(1);

    // Allowlist-only log check: no subject, sender, filename, tags, or body leaked
    const logLines = logSpy.mock.calls.map((c) => String(c[0]));
    const importLine = logLines.find((l) => l.includes('"event":"items.import"'));
    expect(importLine).toBeDefined();
    const logged = JSON.parse(importLine!) as Record<string, unknown>;
    expect(logged.event).toBe("items.import");
    expect(logged.outcome).toBe("ok");
    expect(logged.collection).toBe("inbox");
    expect(logged.attachmentCount).toBe(1);
    for (const line of logLines) {
      expect(line).not.toContain("Purchase #9001");
      expect(line).not.toContain("acme.example");
      expect(line).not.toContain("acme-9001.pdf");
      expect(line).not.toContain("purchases");
    }

    // Verify inbox_search filtering by original 2023 date
    const list2023 = await mcpCall(
      "inbox_search",
      {
        tags: ["acme"],
        since: "2023-05-01T00:00:00Z",
        until: "2023-05-31T23:59:59Z",
      },
      testEnv,
    );
    expect(list2023.items).toHaveLength(1);
    expect(list2023.items[0].id).toBe(created.id);
    expect(list2023.items[0].sender).toBe("Acme Shop <orders@acme.example>");
    expect(list2023.items[0].date).toBe("2023-05-10T09:30:00.000Z");

    // Verify R2 holds ciphertext, not plaintext PDF bytes
    const storedBlob = await blobs.get(`inbox/${created.id}/0`);
    expect(storedBlob).not.toBeNull();
    expect(decoder.decode(storedBlob!)).not.toContain("%PDF-1.4");
  });

  it("imports vault .eml sealed with per-item key and decryptable with vault private key", async () => {
    const testEnv = makeEnv();
    const { privateKey } = await setupVault();
    const token = await mintSession(testEnv.SESSION_SECRET);
    const blobs = new MemoryBlobStore();
    const pdfBytes = encoder.encode("%PDF-1.4\nSecret vault receipt\n%%EOF");
    const eml = buildEml({
      from: '"Tax Office" <info@tax.example>',
      subject: "Vault Tax Notice 2024",
      date: "Fri, 15 Mar 2024 12:00:00 +0000",
      messageId: "<tax-2024@tax.example>",
      text: "Important tax record.",
      pdfBytes,
      pdfName: "tax-2024.pdf",
    });

    const res = await importRequest({
      query: "?collection=vault&tags=tax",
      token,
      body: eml,
      testEnv,
      blobStore: blobs,
    });
    expect(res.status).toBe(201);
    const created = (await res.json()) as { id: string };

    // Fetch via /api/items and decrypt summary + body + attachment
    const itemsRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/items?collection=vault`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
      testEnv,
      "t-list",
    );
    const itemsJson = (await itemsRes!.json()) as {
      items: Array<{
        id: string;
        wrappedKey: string;
        summary: SealedPayload;
      }>;
    };
    expect(itemsJson.items).toHaveLength(1);
    const entry = itemsJson.items[0];
    const itemKeyRaw = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        privateKey,
        fromBase64Url(entry.wrappedKey) as BufferSource,
      ),
    );
    const itemKey = await crypto.subtle.importKey(
      "raw",
      itemKeyRaw,
      "AES-GCM",
      false,
      ["decrypt"],
    );

    const summary = JSON.parse(
      await openVaultSummary(itemKey, entry.id, {
        v: 1,
        alg: "RSA-OAEP-256+A256GCM",
        wrappedKey: entry.wrappedKey,
        summary: entry.summary,
      }),
    ) as ItemMetadata;
    expect(summary.subject).toBe("Vault Tax Notice 2024");
    expect(summary.from).toBe("Tax Office <info@tax.example>");
    expect(summary.forwarded_date).toBe("2024-03-15T12:00:00.000Z");

    const bodyRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/items/${entry.id}/body`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
      testEnv,
      "t-body",
    );
    const bodyJson = (await bodyRes!.json()) as { body: SealedPayload };
    const content = JSON.parse(
      await openVaultBody(itemKey, entry.id, {
        v: 1,
        alg: "RSA-OAEP-256+A256GCM",
        body: bodyJson.body,
      }),
    ) as ItemContent;
    expect(content.text).toContain("Important tax record.");
    expect(content.attachments).toHaveLength(1);

    const attCipher = await blobs.get(`vault/${created.id}/0`);
    expect(attCipher).not.toBeNull();
    expect(decoder.decode(attCipher!)).not.toContain("%PDF-1.4");
    const attPlain = await openBytes(
      itemKey,
      fromBase64Url(content.attachments[0].iv),
      attCipher!,
      buildAad({
        alg: "RSA-OAEP-256+A256GCM",
        id: entry.id,
        collection: "vault",
        part: "att:0",
      }),
    );
    expect(decoder.decode(attPlain)).toBe(decoder.decode(pdfBytes));
  });

  it("handles duplicate Message-ID idempotently per collection and SHA-256 fallback when missing", async () => {
    const testEnv = makeEnv();
    await setupVault();
    const token = await mintSession(testEnv.SESSION_SECRET);

    const withMid = buildEml({ messageId: "<dup-check@shop.example>" });
    const firstInbox = await importRequest({ token, body: withMid, testEnv });
    expect(firstInbox.status).toBe(201);
    const dupInbox = await importRequest({ token, body: withMid, testEnv });
    expect(dupInbox.status).toBe(200);
    expect(await dupInbox.json()).toEqual({
      status: "duplicate",
      collection: "inbox",
    });

    // Same Message-ID imported into vault succeeds (per-collection dedup)
    const firstVault = await importRequest({
      query: "?collection=vault",
      token,
      body: withMid,
      testEnv,
    });
    expect(firstVault.status).toBe(201);

    // Missing Message-ID uses deterministic SHA-256 fallback
    const noMid = buildEml({
      messageId: null,
      subject: "No Message-ID Receipt",
    });
    const noMid1 = await importRequest({ token, body: noMid, testEnv });
    expect(noMid1.status).toBe(201);
    const noMid2 = await importRequest({ token, body: noMid, testEnv });
    expect(noMid2.status).toBe(200);
    expect(await noMid2.json()).toEqual({
      status: "duplicate",
      collection: "inbox",
    });
  });

  it("prefers inner forwarded date over outer Date and clamps out-of-range dates to null", async () => {
    const testEnv = makeEnv();
    const token = await mintSession(testEnv.SESSION_SECRET);

    const fwdEml = buildEml({
      messageId: "<fwd-inner@example.test>",
      date: "Sat, 26 Dec 2026 10:00:00 +0000",
      text: [
        "> Begin forwarded message:",
        "> From: Store <store@shop.example>",
        "> Date: 23 December 2026 at 16:02:28 CET",
        ">",
        "> Order details",
      ].join("\n"),
    });
    const r1 = await importRequest({ token, body: fwdEml, testEnv });
    expect(r1.status).toBe(201);
    const j1 = (await r1.json()) as { id: string };

    const oldEml = buildEml({
      messageId: "<too-old@example.test>",
      date: "Mon, 01 Jan 1985 00:00:00 +0000",
      text: "Ancient email",
    });
    const r2 = await importRequest({ token, body: oldEml, testEnv });
    expect(r2.status).toBe(201);
    const j2 = (await r2.json()) as { id: string };

    const listed = await mcpCall("inbox_search", { limit: 10 }, testEnv);
    const byId = new Map<string, { date: string }>(
      listed.items.map((it: { id: string; date: string }) => [it.id, it]),
    );
    expect(byId.get(j1.id)?.date).toBe("2026-12-23T15:02:28.000Z");
    expect(byId.get(j2.id)?.date.startsWith("1985-")).toBe(false);
  });

  it("rejects headerless/non-email payloads and handles aborted streams without Telegram alerts", async () => {
    const testEnv = makeEnv();
    const token = await mintSession(testEnv.SESSION_SECRET);

    for (const payload of [
      "hello world",
      "%PDF-1.4\n1 0 obj\n<<>>\nendobj\n",
      "Note: buy milk\r\n\r\nbody",
    ]) {
      const res = await importRequest({ token, body: payload, testEnv });
      expect(res.status).toBe(400);
      const json = (await res.json()) as { errorCode: string };
      expect(json.errorCode).toBe("parse_error");
    }

    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    const brokenStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode("From: a@b.example\r\n"));
        controller.error(new Error("client aborted upload"));
      },
    });
    const streamErrRes = await importRequest({
      token,
      body: brokenStream,
      testEnv,
      fetchFn: tgFetch,
    });
    expect(streamErrRes.status).toBe(400);
    const streamJson = (await streamErrRes.json()) as { errorCode: string };
    expect(streamJson.errorCode).toBe("stream_error");
    expect(alerts).toHaveLength(0);
  });

  it("accepts message/rfc822; charset=utf-8, empty tags=, drops small cid images, and extracts forwarded_from", async () => {
    const testEnv = makeEnv();
    const token = await mintSession(testEnv.SESSION_SECRET);
    const blobs = new MemoryBlobStore();
    const boundary = "----=_CidFilterBoundary_5678";
    const tinyPng = Buffer.from(new Uint8Array(64).fill(1)).toString("base64");
    const pdfB64 = Buffer.from(encoder.encode("%PDF-1.4\nReceipt\n%%EOF")).toString("base64");
    const eml = [
      "From: owner@example.com",
      "To: owner@example.com",
      "Subject: Fwd: Order #77",
      "Date: Wed, 10 May 2023 10:00:00 +0000",
      "Message-ID: <cid-filter@example.com>",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      "",
      `--${boundary}`,
      'Content-Type: text/plain; charset="utf-8"',
      "",
      "---------- Forwarded message ---------",
      "From: Cool Shop <billing@coolshop.example>",
      "Date: Tue, 9 May 2023 08:15:00 +0000",
      "",
      "See attached receipt.",
      `--${boundary}`,
      'Content-Type: image/png; name="logo.png"',
      'Content-Disposition: inline; filename="logo.png"',
      "Content-ID: <sig-logo@coolshop.example>",
      "Content-Transfer-Encoding: base64",
      "",
      tinyPng,
      `--${boundary}`,
      'Content-Type: application/pdf; name="receipt.pdf"',
      'Content-Disposition: attachment; filename="receipt.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      pdfB64,
      `--${boundary}--`,
      "",
    ].join("\r\n");

    const res = await importRequest({
      query: "?collection=inbox&tags=",
      contentType: "message/rfc822; charset=utf-8",
      token,
      body: eml,
      testEnv,
      blobStore: blobs,
    });
    expect(res.status).toBe(201);
    const created = (await res.json()) as {
      id: string;
      tags: string[];
      attachmentCount: number;
    };
    expect(created.tags).toEqual([]);
    expect(created.attachmentCount).toBe(1);
    expect(blobs.data.size).toBe(1);
    expect(blobs.data.has(`inbox/${created.id}/0`)).toBe(true);

    const listed = await mcpCall("inbox_search", { limit: 10 }, testEnv);
    expect(listed.items[0].sender).toBe("Cool Shop <billing@coolshop.example>");
    expect(listed.items[0].attachments).toHaveLength(1);
    expect(listed.items[0].attachments[0].filename).toBe("receipt.pdf");
  });

  it("enforces post-parse limits and rolls back blobs + alerts Telegram on blob_put_failed", async () => {
    const highLimitEnv = makeEnv({ MAX_RAW_EMAIL_BYTES: "20000000" });
    const token = await mintSession(highLimitEnv.SESSION_SECRET);

    // subject_too_long (> 500 chars)
    const subjRes = await importRequest({
      token,
      body: buildEml({ subject: "S".repeat(501), messageId: "<lim-subj@e.test>" }),
      testEnv: highLimitEnv,
    });
    expect(subjRes.status).toBe(400);
    expect(((await subjRes.json()) as { errorCode: string }).errorCode).toBe(
      "subject_too_long",
    );

    // filename_too_long (> 255 chars)
    const fnRes = await importRequest({
      token,
      body: buildEml({
        messageId: "<lim-fn@e.test>",
        pdfBytes: encoder.encode("small"),
        pdfName: `${"a".repeat(256)}.pdf`,
      }),
      testEnv: highLimitEnv,
    });
    expect(fnRes.status).toBe(400);
    expect(((await fnRes.json()) as { errorCode: string }).errorCode).toBe(
      "filename_too_long",
    );

    // 51 MIME parts hit postal-mime's maxPartCount (50) first -> parse_error (400)
    const boundary51 = "----=_ManyAtt_51";
    const parts51 = [
      "From: a@example.com",
      "To: b@example.com",
      "Subject: Many",
      "Message-ID: <lim-51@e.test>",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary51}"`,
      "",
    ];
    for (let i = 0; i < 51; i++) {
      parts51.push(
        `--${boundary51}`,
        `Content-Type: application/octet-stream; name="f${i}.bin"`,
        `Content-Disposition: attachment; filename="f${i}.bin"`,
        "Content-Transfer-Encoding: base64",
        "",
        "YQ==",
      );
    }
    parts51.push(`--${boundary51}--`, "");
    const manyMimeRes = await importRequest({
      token,
      body: parts51.join("\r\n"),
      testEnv: highLimitEnv,
    });
    expect(manyMimeRes.status).toBe(400);
    expect(((await manyMimeRes.json()) as { errorCode: string }).errorCode).toBe(
      "parse_error",
    );

    // Direct guard test for > 50 kept attachments -> too_many_attachments (400)
    vi.spyOn(PostalMime, "parse").mockResolvedValueOnce({
      headers: [{ key: "from", originalKey: "From", value: "a@example.com" }],
      headerLines: [],
      from: { name: "", address: "a@example.com" },
      to: [{ name: "", address: "b@example.com" }],
      messageId: "<lim-51-guard@e.test>",
      subject: "Many",
      text: "Body",
      attachments: Array.from({ length: LIMITS.MAX_ATTACHMENTS + 1 }, (_, i) => ({
        filename: `att-${i}.pdf`,
        mimeType: "application/pdf",
        disposition: "attachment",
        content: encoder.encode("pdf"),
      })),
    } as unknown as Email);
    const manyGuardRes = await importRequest({
      token,
      body: buildEml({ messageId: "<lim-51-guard@e.test>" }),
      testEnv: highLimitEnv,
    });
    expect(manyGuardRes.status).toBe(400);
    expect(((await manyGuardRes.json()) as { errorCode: string }).errorCode).toBe(
      "too_many_attachments",
    );

    // oversize_content (> 2 MB text)
    const bigTextRes = await importRequest({
      token,
      body: buildEml({
        messageId: "<lim-content@e.test>",
        text: "x".repeat(2 * 1024 * 1024 + 100),
      }),
      testEnv: highLimitEnv,
    });
    expect(bigTextRes.status).toBe(413);
    expect(((await bigTextRes.json()) as { errorCode: string }).errorCode).toBe(
      "oversize_content",
    );

    // oversize_attachment (> 10 MB)
    const hugeAttBytes = new Uint8Array(10 * 1024 * 1024 + 16).fill(65);
    const bigAttRes = await importRequest({
      token,
      body: buildEml({
        messageId: "<lim-att@e.test>",
        pdfBytes: hugeAttBytes,
        pdfName: "huge.pdf",
      }),
      testEnv: highLimitEnv,
    });
    expect(bigAttRes.status).toBe(413);
    expect(((await bigAttRes.json()) as { errorCode: string }).errorCode).toBe(
      "oversize_attachment",
    );

    // blob_put_failed on 2nd attachment rolls back 1st blob and sends Telegram alert
    const boundary2 = "----=_Rollback_2";
    const twoAttEml = [
      "From: a@example.com",
      "To: b@example.com",
      "Subject: Rollback test",
      "Message-ID: <lim-rollback@e.test>",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary2}"`,
      "",
      `--${boundary2}`,
      'Content-Type: application/pdf; name="one.pdf"',
      'Content-Disposition: attachment; filename="one.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      Buffer.from("first").toString("base64"),
      `--${boundary2}`,
      'Content-Type: application/pdf; name="two.pdf"',
      'Content-Disposition: attachment; filename="two.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      Buffer.from("second").toString("base64"),
      `--${boundary2}--`,
      "",
    ].join("\r\n");

    const backing = new MemoryBlobStore();
    let putCount = 0;
    const flakyStore: BlobStore = {
      async put(key, bytes) {
        putCount++;
        if (putCount === 2) throw new Error("R2 unavailable");
        await backing.put(key, bytes);
      },
      get: (k) => backing.get(k),
      delete: (k) => backing.delete(k),
      deleteMany: (ks) => backing.deleteMany(ks),
    };
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    const failBlobRes = await importRequest({
      token,
      body: twoAttEml,
      testEnv: highLimitEnv,
      blobStore: flakyStore,
      fetchFn: tgFetch,
    });
    expect(failBlobRes.status).toBe(500);
    expect(((await failBlobRes.json()) as { errorCode: string }).errorCode).toBe(
      "blob_put_failed",
    );
    expect(backing.data.size).toBe(0);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toContain("items.import");
    expect(alerts[0]).toContain("blob_put_failed");
  });

  it("exposes maxRawEmailBytes from GET /api/items and serves updated Import UI & CSS", async () => {
    const customEnv = makeEnv({ MAX_RAW_EMAIL_BYTES: "20971520" });
    const token = await mintSession(customEnv.SESSION_SECRET);

    const itemsRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/items`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
      customEnv,
      "t-max",
    );
    expect(itemsRes!.status).toBe(200);
    const itemsJson = (await itemsRes!.json()) as { maxRawEmailBytes: number };
    expect(itemsJson.maxRawEmailBytes).toBe(20971520);

    const htmlRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/items`),
      customEnv,
      "t-html",
    );
    const html = await htmlRes!.text();
    expect(html).toContain('id="refresh-btn"');
    expect(html).toContain('id="import-btn"');
    expect(html).toContain('id="import-modal-scrim"');
    expect(html).toContain('id="import-reauth-form"');

    const jsRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/assets/items.js`),
      customEnv,
      "t-js",
    );
    const js = await jsRes!.text();
    expect(js).toContain("refreshItems");
    expect(js).toContain("/api/import/eml");
    expect(js).toContain("maxRawEmailBytes");
    expect(js).toContain("unlockWithPassphrase");
    expect(js).toContain("importCurrentFile");
    expect(js).toContain("importProgressPct");
    expect(js).toContain('"imported"');
    expect(js).toContain('"duplicate"');
    expect(js).not.toContain("Exceeds 15 MB limit");
    expect(js).not.toContain("innerHTML");
    expect(js).not.toContain("DOMParser");

    const cssRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/assets/app.css`),
      customEnv,
      "t-css",
    );
    const css = await cssRes!.text();
    expect(css).toContain("max-height: calc(100vh - 32px)");
  });
});
