import { env, runInDurableObject } from "cloudflare:test";
import PostalMime, { type Email } from "postal-mime";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  buildAad,
  fromBase64Url,
  hmacSha256Hex,
  importAesKey,
  openBytes,
  openInboxBody,
  openVaultBody,
  openVaultSummary,
  sha256Base64Url,
  toBase64Url,
} from "../src/crypto";
import { handleEmail } from "../src/email";
import type { GateDO } from "../src/gate-do";
import type {
  Env,
  ItemContent,
  ItemMetadata,
  SealedBodyEnvelope,
  SealedSummaryEnvelope,
} from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

let seq = 0;

function makeTestEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...typedEnv,
    NOTIFY_ON_ERRORS: "false",
    LOG_ENABLED: "true",
    ...overrides,
  };
}

function freshStub(prefix: string): DurableObjectStub<GateDO> {
  const id = typedEnv.GATE_DO.idFromName(`${prefix}-${Date.now()}-${++seq}`);
  return typedEnv.GATE_DO.get(id) as DurableObjectStub<GateDO>;
}

function makeCtx(): ExecutionContext {
  const promises: Promise<unknown>[] = [];
  return {
    waitUntil(p: Promise<unknown>) {
      promises.push(p);
    },
    passThroughOnException() {},
    props: {},
  } as unknown as ExecutionContext;
}

function decodeBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

class MemoryBlobStore implements BlobStore {
  readonly store = new Map<string, Uint8Array>();
  readonly putCalls: string[] = [];
  readonly deleteCalls: string[] = [];
  failOnPutKeyIndex?: number;
  failOnDeleteKey?: string;

  async put(key: string, data: Uint8Array): Promise<void> {
    this.putCalls.push(key);
    if (
      this.failOnPutKeyIndex !== undefined &&
      this.putCalls.length - 1 === this.failOnPutKeyIndex
    ) {
      throw new Error("Simulated R2 put failure");
    }
    this.store.set(key, data.slice());
  }

  async get(key: string): Promise<Uint8Array | null> {
    const val = this.store.get(key);
    return val ? val.slice() : null;
  }

  async delete(key: string): Promise<void> {
    this.deleteCalls.push(key);
    if (this.failOnDeleteKey === key) {
      throw new Error("Simulated R2 delete failure");
    }
    this.store.delete(key);
  }

  async deleteMany(keys: string[]): Promise<void> {
    for (const key of keys) {
      await this.delete(key);
    }
  }
}

function makeAuthHeaders(opts: {
  from?: string;
  to?: string;
  messageId?: string;
  subject?: string;
  date?: string;
  contentType?: string;
  authPass?: boolean;
}): string[] {
  const from = opts.from ?? "owner@example.com";
  const fromDomain = from.includes("@") ? from.slice(from.lastIndexOf("@") + 1) : "example.com";
  const to = opts.to ?? "inbox+shopping@example.com";
  const messageId = opts.messageId ?? `<msg-${++seq}@example.com>`;
  const subject = opts.subject ?? "Weekly Digest";
  const date = opts.date ?? "Tue, 01 Dec 2026 10:00:00 +0000";
  const contentType = opts.contentType ?? "text/plain; charset=utf-8";

  const authResult = opts.authPass === false ? "fail" : "pass";
  return [
    `ARC-Authentication-Results: i=1; mx.cloudflare.net; dmarc=${authResult} header.from=${fromDomain}`,
    `Authentication-Results: mx.cloudflare.net; dmarc=${authResult} header.from=${fromDomain}`,
    `From: ${from}`,
    `To: ${to}`,
    `Message-ID: ${messageId}`,
    `Subject: ${subject}`,
    `Date: ${date}`,
    `MIME-Version: 1.0`,
    `Content-Type: ${contentType}`,
  ];
}

function makeMockMessage(opts: {
  to: string;
  rawBytes?: Uint8Array;
  rawSize?: number;
  stream?: ReadableStream<Uint8Array>;
}): {
  message: ForwardableEmailMessage;
  getRejected: () => string | null;
  rejectCalls: string[];
} {
  const rejectCalls: string[] = [];
  const rawBytes = opts.rawBytes ?? new Uint8Array(0);
  const stream =
    opts.stream ??
    new ReadableStream<Uint8Array>({
      start(controller) {
        if (rawBytes.byteLength > 0) {
          controller.enqueue(rawBytes);
        }
        controller.close();
      },
    });

  const message = {
    from: "owner@example.com",
    to: opts.to,
    raw: stream,
    rawSize: opts.rawSize ?? rawBytes.byteLength,
    headers: new Headers(),
    setReject(reason: string) {
      rejectCalls.push(reason);
    },
    forward: async () => {},
    reply: async () => {},
  } as unknown as ForwardableEmailMessage;

  return {
    message,
    getRejected: () => rejectCalls[0] ?? null,
    rejectCalls,
  };
}

function buildMultipartEmail(opts: {
  to?: string;
  from?: string;
  subject?: string;
  messageId?: string;
  text: string;
  html?: string;
  parts?: Array<{
    filename?: string;
    contentType: string;
    disposition: "attachment" | "inline";
    contentId?: string;
    data: Uint8Array;
  }>;
}): Uint8Array {
  const boundary = "----agentgate-boundary-12345";
  const headers = makeAuthHeaders({
    from: opts.from,
    to: opts.to,
    subject: opts.subject,
    messageId: opts.messageId,
    contentType: `multipart/mixed; boundary="${boundary}"`,
  });

  const chunks: string[] = [];
  chunks.push(headers.join("\r\n"), "", "");

  chunks.push(`--${boundary}`);
  chunks.push("Content-Type: text/plain; charset=utf-8");
  chunks.push("");
  chunks.push(opts.text);

  if (opts.html !== undefined) {
    chunks.push(`--${boundary}`);
    chunks.push("Content-Type: text/html; charset=utf-8");
    chunks.push("");
    chunks.push(opts.html);
  }

  for (const part of opts.parts ?? []) {
    chunks.push(`--${boundary}`);
    chunks.push(
      part.filename
        ? `Content-Type: ${part.contentType}; name="${part.filename}"`
        : `Content-Type: ${part.contentType}`,
    );
    chunks.push(
      part.filename
        ? `Content-Disposition: ${part.disposition}; filename="${part.filename}"`
        : `Content-Disposition: ${part.disposition}`,
    );
    if (part.contentId) {
      chunks.push(`Content-ID: <${part.contentId}>`);
    }
    chunks.push("Content-Transfer-Encoding: base64");
    chunks.push("");
    chunks.push(encodeBase64(part.data));
  }

  chunks.push(`--${boundary}--`, "");
  return encoder.encode(chunks.join("\r\n"));
}

describe("handleEmail (Task 6)", () => {
  let consoleSpy: ReturnType<typeof vi.spyOn>;
  let loggedLines: Array<Record<string, unknown>>;

  beforeEach(() => {
    loggedLines = [];
    consoleSpy = vi.spyOn(console, "log").mockImplementation((line: unknown) => {
      if (typeof line === "string") {
        try {
          loggedLines.push(JSON.parse(line) as Record<string, unknown>);
        } catch {
          // ignore non-json
        }
      }
    });
  });

  afterEach(() => {
    consoleSpy.mockRestore();
    vi.restoreAllMocks();
  });

  it("ingests inbox email with forwarded text, drops small cid logo, seals body & R2 blobs", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("happy");
    const fetchCalls: Array<{ url: string; body: string }> = [];
    const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      fetchCalls.push({ url: String(input), body: String(init?.body ?? "") });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const icsBytes = encoder.encode(
      "BEGIN:VCALENDAR\nSUMMARY:Flight Check-in\nEND:VCALENDAR\n",
    );
    const pdfBytes = encoder.encode("%PDF-1.4\nCONFIDENTIAL-RECEIPT-BODY-98765\n%%EOF");
    const tinyLogo = new Uint8Array(1024).fill(0x89); // < 50 KB inline cid image

    const rawBytes = buildMultipartEmail({
      to: "inbox+shopping+travel@example.com",
      subject: "Secret Subject Marker XYZ123",
      messageId: "<happy-1@example.com>",
      text: [
        "FYI forwarding this",
        "---------- Forwarded message ---------",
        "From: Airline Billing <billing@airline.example>",
        "Date: Tue, 01 Dec 2026 09:00:00 +0000",
        "Subject: Secret Subject Marker XYZ123",
        "",
        "Your receipt is attached.",
      ].join("\r\n"),
      html: '<p>Your receipt <img src="cid:logo1"></p>',
      parts: [
        {
          filename: "trip.ics",
          contentType: "text/calendar",
          disposition: "attachment",
          data: icsBytes,
        },
        {
          filename: "receipt.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: pdfBytes,
        },
        {
          filename: "logo.png",
          contentType: "image/png",
          disposition: "inline",
          contentId: "logo1",
          data: tinyLogo,
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox+shopping+travel@example.com",
      rawBytes,
    });

    // Omit deps.blobStore to exercise the default R2BlobStore(env.BLOBS) path.
    await handleEmail(message, testEnv, makeCtx(), {
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBeNull();
    expect(fetchCalls).toHaveLength(0);

    // Check GateDO rows
    const stored = await runInDurableObject(doStub, async (_instance, state) => {
      const items = state.storage.sql
        .exec<{
          id: string;
          collection: string;
          tags_json: string;
          metadata_json: string | null;
          summary_json: string | null;
          attachment_count: number;
          message_id_hmac: string;
        }>("SELECT * FROM items")
        .toArray();
      const bodies = state.storage.sql
        .exec<{ item_id: string; body_json: string }>("SELECT * FROM item_bodies")
        .toArray();
      return { items, bodies };
    });

    expect(stored.items).toHaveLength(1);
    expect(stored.bodies).toHaveLength(1);

    const row = stored.items[0];
    expect(row.collection).toBe("inbox");
    expect(JSON.parse(row.tags_json)).toEqual(["shopping", "travel"]);
    expect(row.summary_json).toBeNull();
    expect(row.attachment_count).toBe(2);

    const expectedHmac = await hmacSha256Hex(
      testEnv.SESSION_SECRET,
      "mid:inbox:<happy-1@example.com>",
    );
    expect(row.message_id_hmac).toBe(expectedHmac);

    const meta = JSON.parse(row.metadata_json!) as ItemMetadata;
    expect(meta.from).toBe("owner@example.com");
    expect(meta.forwarded_from).toBe("Airline Billing <billing@airline.example>");
    expect(meta.subject).toBe("Secret Subject Marker XYZ123");
    expect(meta.attachments).toEqual([
      {
        index: 0,
        filename: "trip.ics",
        content_type: "text/calendar",
        size: icsBytes.byteLength,
      },
      {
        index: 1,
        filename: "receipt.pdf",
        content_type: "application/pdf",
        size: pdfBytes.byteLength,
      },
    ]);

    // Verify sealed body decrypts properly and references both blob keys
    const inboxKey = await importAesKey(decodeBase64(testEnv.INBOX_KEY), [
      "encrypt",
      "decrypt",
    ]);
    const bodyEnv = JSON.parse(stored.bodies[0].body_json) as SealedBodyEnvelope;
    expect(stored.bodies[0].body_json).not.toContain("Your receipt is attached.");
    const content = JSON.parse(
      await openInboxBody(inboxKey, row.id, bodyEnv),
    ) as ItemContent;
    expect(content.headers.from).toBe("owner@example.com");
    expect(content.headers.to).toBe("inbox+shopping+travel@example.com");
    expect(content.headers.subject).toBe("Secret Subject Marker XYZ123");
    expect(content.headers.message_id).toBe("<happy-1@example.com>");
    expect(content.forwarded_from).toBe("Airline Billing <billing@airline.example>");
    expect(content.attachments).toHaveLength(2);
    expect(content.attachments[0].blob_key).toBe(`inbox/${row.id}/0`);
    expect(content.attachments[1].blob_key).toBe(`inbox/${row.id}/1`);

    // Verify default R2 binding holds ONLY ciphertext (not PDF/ICS plaintext) and decrypts back cleanly
    const obj0 = await testEnv.BLOBS.get(`inbox/${row.id}/0`);
    const obj1 = await testEnv.BLOBS.get(`inbox/${row.id}/1`);
    expect(obj0).not.toBeNull();
    expect(obj1).not.toBeNull();
    const blob0Ct = new Uint8Array(await obj0!.arrayBuffer());
    const blob1Ct = new Uint8Array(await obj1!.arrayBuffer());
    expect(decoder.decode(blob0Ct)).not.toContain("BEGIN:VCALENDAR");
    expect(decoder.decode(blob1Ct)).not.toContain("CONFIDENTIAL-RECEIPT-BODY");

    const pt0 = await openBytes(
      inboxKey,
      fromBase64Url(content.attachments[0].iv),
      blob0Ct,
      buildAad({ alg: "A256GCM", id: row.id, collection: "inbox", part: "att:0" }),
    );
    const pt1 = await openBytes(
      inboxKey,
      fromBase64Url(content.attachments[1].iv),
      blob1Ct,
      buildAad({ alg: "A256GCM", id: row.id, collection: "inbox", part: "att:1" }),
    );
    expect(pt0).toEqual(icsBytes);
    expect(pt1).toEqual(pdfBytes);
    await testEnv.BLOBS.delete(`inbox/${row.id}/0`);
    await testEnv.BLOBS.delete(`inbox/${row.id}/1`);

    // Verify allowlisted log contains zero PII
    const log = loggedLines.find((l) => l.event === "email.ingest");
    expect(log).toBeDefined();
    expect(log!.outcome).toBe("ok");
    expect(log!.collection).toBe("inbox");
    expect(log!.tagCount).toBe(2);
    expect(log!.attachmentCount).toBe(2);
    expect(typeof log!.rawSize).toBe("number");
    expect(typeof log!.contentBytes).toBe("number");
    expect(typeof log!.attachmentBytes).toBe("number");
    expect(typeof log!.parseMs).toBe("number");
    expect(typeof log!.blobMs).toBe("number");
    expect(typeof log!.durationMs).toBe("number");
    const serialized = JSON.stringify(log);
    expect(serialized).not.toContain("Secret Subject Marker");
    expect(serialized).not.toContain("owner@example.com");
    expect(serialized).not.toContain("billing@airline.example");
    expect(serialized).not.toContain("receipt.pdf");
    expect(serialized).not.toContain("trip.ics");
  });

  it("handles RFC 5322 address groups in To header without false mismatch", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("group-to");
    const blobs = new MemoryBlobStore();

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "Team: inbox+news@example.com, other@example.com;",
          messageId: "<group-to-1@example.com>",
        }),
        "",
        "Hello group!",
      ].join("\r\n"),
    );

    const { message, getRejected } = makeMockMessage({
      to: "inbox+news@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      doStub,
    });

    expect(getRejected()).toBeNull();
  });

  it("rejects vault@ generically in Phase 1 with vault_not_configured", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("vault-reject");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "vault+tax@example.com",
          messageId: "<vault-1@example.com>",
        }),
        "",
        "Sensitive tax doc",
      ].join("\r\n"),
    );

    const { message, getRejected } = makeMockMessage({
      to: "vault+tax@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    const log = loggedLines.find((l) => l.event === "email.ingest");
    expect(log!.outcome).toBe("reject");
    expect(log!.errorCode).toBe("vault_not_configured");
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const sent = JSON.parse(String((fetchFn.mock.calls[0] as unknown as [string, RequestInit])[1].body));
    expect(sent.text).toContain("vault_not_configured");
    expect(sent.text).not.toContain("Sensitive");
    expect(sent.parse_mode).toBeUndefined();
    expect(sent.link_preview_options).toEqual({ is_disabled: true });
  });

  it("fails fast on post-auth oversize rawSize without draining body stream and throttles Telegram alerts", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("oversize-raw");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const makeTrackedStream = () => {
      let pullCount = 0;
      let cancelled = false;
      const headerChunk = encoder.encode(
        [...makeAuthHeaders({ to: "inbox@example.com" }), "", ""].join("\r\n"),
      );
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pullCount++;
          if (pullCount === 1) {
            controller.enqueue(headerChunk);
          } else {
            controller.enqueue(new Uint8Array(64 * 1024));
          }
        },
        cancel() {
          cancelled = true;
        },
      });
      return { stream, getPullCount: () => pullCount, isCancelled: () => cancelled };
    };

    const s1 = makeTrackedStream();
    const m1 = makeMockMessage({
      to: "inbox@example.com",
      stream: s1.stream,
      rawSize: LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES + 1234,
    });

    await handleEmail(m1.message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(m1.getRejected()).toBe("Message rejected");
    expect(s1.isCancelled()).toBe(true);
    expect(s1.getPullCount()).toBe(1); // stopped immediately after header chunk
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("oversize_raw_email");
    expect(loggedLines[0].rawSize).toBe(LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES + 1234);
    expect(fetchFn).toHaveBeenCalledTimes(1);

    const payload = JSON.parse(String((fetchFn.mock.calls[0] as unknown as [string, RequestInit])[1].body));
    expect(payload.text).toContain("oversize_raw_email");
    expect(payload.text).toContain(String(LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES + 1234));

    // Second hit with same errorCode within 15 min is throttled
    const s2 = makeTrackedStream();
    const m2 = makeMockMessage({
      to: "inbox@example.com",
      stream: s2.stream,
      rawSize: LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES + 5678,
    });
    await handleEmail(m2.message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });
    expect(m2.getRejected()).toBe("Message rejected");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("aborts while buffering remainder if actual stream exceeds MAX_RAW_EMAIL_BYTES", async () => {
    const testEnv = makeTestEnv({
      MAX_RAW_EMAIL_BYTES: "4096",
      NOTIFY_ON_ERRORS: "true",
    });
    const doStub = freshStub("stream-overflow");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    let pulls = 0;
    let cancelled = false;
    const headerChunk = encoder.encode(
      [...makeAuthHeaders({ to: "inbox@example.com" }), "", ""].join("\r\n"),
    );
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        if (pulls === 1) {
          controller.enqueue(headerChunk);
        } else {
          controller.enqueue(new Uint8Array(2048));
        }
      },
      cancel() {
        cancelled = true;
      },
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      stream,
      rawSize: 500, // under-reported rawSize
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(cancelled).toBe(true);
    expect(pulls).toBeLessThanOrEqual(4);
    expect(loggedLines[0].errorCode).toBe("oversize_raw_email");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("rejects unauthenticated spoof even when rawSize > 15 MB with <= 64 KB read and NO Telegram alert", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("spoof-oversize");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    let bytesRead = 0;
    let cancelled = false;
    const headerChunk = encoder.encode(
      [
        ...makeAuthHeaders({
          from: "attacker@evil.example",
          to: "inbox@example.com",
        }),
        "",
        "",
      ].join("\r\n"),
    );
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (bytesRead === 0) {
          bytesRead += headerChunk.byteLength;
          controller.enqueue(headerChunk);
        } else {
          const chunk = new Uint8Array(64 * 1024);
          bytesRead += chunk.byteLength;
          controller.enqueue(chunk);
        }
      },
      cancel() {
        cancelled = true;
      },
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      stream,
      rawSize: LIMITS.DEFAULT_MAX_RAW_EMAIL_BYTES + 100,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(cancelled).toBe(true);
    expect(bytesRead).toBeLessThanOrEqual(LIMITS.HEADER_BYTES);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(loggedLines[0].outcome).toBe("reject");
    expect(loggedLines[0].errorCode).toBe("sender_not_allowed");
  });

  it("rejects oversize content (> 2 MB) without uploading blobs", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("oversize-content");
    const blobs = new MemoryBlobStore();

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      text: "A".repeat(LIMITS.MAX_CONTENT_BYTES + 100),
      parts: [
        {
          filename: "note.txt",
          contentType: "text/plain",
          disposition: "attachment",
          data: encoder.encode("small"),
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("oversize_content");
    expect(typeof loggedLines[0].contentBytes).toBe("number");
  });

  it("rejects oversize attachment (> 10 MB) without uploading blobs", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("oversize-att");
    const blobs = new MemoryBlobStore();

    const hugePdf = new Uint8Array(LIMITS.MAX_ATTACHMENT_BYTES + 10);
    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      text: "Big PDF attached",
      parts: [
        {
          filename: "huge.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: hugePdf,
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("oversize_attachment");
    expect(loggedLines[0].attachmentBytes).toBe(hugePdf.byteLength);
  });

  it("maps postal-mime EMAXPARTCOUNT (> 50 MIME parts) to parse_error", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("too-many-parts");
    const blobs = new MemoryBlobStore();

    const parts = Array.from({ length: LIMITS.MAX_ATTACHMENTS + 1 }, (_, i) => ({
      filename: `file-${i}.txt`,
      contentType: "text/plain",
      disposition: "attachment" as const,
      data: encoder.encode("x"),
    }));
    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      text: "Lots of attachments",
      parts,
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("parse_error");
  });

  it("enforces Step 5 > 50 kept attachments guard directly with too_many_attachments", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("too-many-kept-atts");
    const blobs = new MemoryBlobStore();
    const mid = `<kept-51-${++seq}@example.com>`;

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({ to: "inbox@example.com", messageId: mid }),
        "",
        "Body",
      ].join("\r\n"),
    );

    vi.spyOn(PostalMime, "parse").mockResolvedValueOnce({
      headers: [],
      headerLines: [],
      from: { name: "", address: "owner@example.com" },
      to: [{ name: "", address: "inbox@example.com" }],
      messageId: mid,
      subject: "Hi",
      text: "Body",
      attachments: Array.from({ length: LIMITS.MAX_ATTACHMENTS + 1 }, (_, i) => ({
        filename: `att-${i}.pdf`,
        mimeType: "application/pdf",
        disposition: "attachment",
        content: encoder.encode("pdf"),
      })),
    } as unknown as Email);

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("too_many_attachments");
  });

  it("rejects subject > 500 chars", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("subject-long");
    const blobs = new MemoryBlobStore();

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "inbox@example.com",
          subject: "S".repeat(LIMITS.MAX_SUBJECT_CHARS + 1),
        }),
        "",
        "Body",
      ].join("\r\n"),
    );

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("subject_too_long");
  });

  it("rejects filename > 255 chars", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("filename-long");
    const blobs = new MemoryBlobStore();

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      text: "Body",
      parts: [
        {
          filename: `${"f".repeat(LIMITS.MAX_FILENAME_CHARS)}.pdf`,
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("pdf"),
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("filename_too_long");
  });

  it("rejects postal-mime From, To, and Message-ID mismatches", async () => {
    const testEnv = makeTestEnv();
    const blobs = new MemoryBlobStore();

    const cases: Array<{
      label: string;
      override: Record<string, unknown>;
      expectedCode: string;
    }> = [
      {
        label: "from mismatch",
        override: { from: { name: "", address: "spoof@evil.example" } },
        expectedCode: "from_mismatch",
      },
      {
        label: "to mismatch",
        override: { to: [{ name: "", address: "other@example.com" }] },
        expectedCode: "to_mismatch",
      },
      {
        label: "message-id mismatch",
        override: { messageId: "<different@example.com>" },
        expectedCode: "message_id_mismatch",
      },
    ];

    for (const tc of cases) {
      loggedLines = [];
      const doStub = freshStub(`mismatch-${tc.expectedCode}`);
      const mid = `<orig-${++seq}@example.com>`;
      const rawBytes = encoder.encode(
        [
          ...makeAuthHeaders({ to: "inbox@example.com", messageId: mid }),
          "",
          "Body",
        ].join("\r\n"),
      );
      vi.spyOn(PostalMime, "parse").mockResolvedValueOnce({
        headers: [],
        headerLines: [],
        from: { name: "", address: "owner@example.com" },
        to: [{ name: "", address: "inbox@example.com" }],
        messageId: mid,
        subject: "Hi",
        text: "Body",
        attachments: [],
        ...tc.override,
      } as unknown as Email);

      const { message, getRejected } = makeMockMessage({
        to: "inbox@example.com",
        rawBytes,
      });

      await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });
      expect(getRejected(), tc.label).toBe("Message rejected");
      expect(loggedLines[0].errorCode, tc.label).toBe(tc.expectedCode);
    }
  });

  it("rejects duplicate Message-ID before uploading blobs", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("dup-mid");
    const blobs = new MemoryBlobStore();

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<dup-1@example.com>",
      text: "First copy",
      parts: [
        {
          filename: "doc.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("pdf-bytes"),
        },
      ],
    });

    const m1 = makeMockMessage({ to: "inbox@example.com", rawBytes });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m1.getRejected()).toBeNull();
    expect(blobs.putCalls).toHaveLength(1);

    loggedLines = [];
    const m2 = makeMockMessage({ to: "inbox@example.com", rawBytes });
    await handleEmail(m2.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m2.getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(1); // no extra blob uploaded
    expect(loggedLines[0].errorCode).toBe("duplicate_message_id");
  });

  it("rolls back already-uploaded blobs when a subsequent blobStore.put fails", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("blob-fail");
    const blobs = new MemoryBlobStore();
    blobs.failOnPutKeyIndex = 2; // fail on attachment #2 after #0 and #1 succeed
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<rollback-put@example.com>",
      text: "Three attachments",
      parts: [
        {
          filename: "a0.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("000"),
        },
        {
          filename: "a1.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("111"),
        },
        {
          filename: "a2.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("222"),
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(3);
    expect(blobs.deleteCalls).toEqual([blobs.putCalls[0], blobs.putCalls[1]]);
    expect(blobs.store.size).toBe(0);
    expect(loggedLines[0].errorCode).toBe("blob_put_failed");
    expect(fetchFn).toHaveBeenCalledTimes(1);

    const count = await runInDurableObject(doStub, async (_instance, state) => {
      return state.storage.sql
        .exec<{ c: number }>("SELECT COUNT(*) AS c FROM items")
        .one().c;
    });
    expect(count).toBe(0);
  });

  it("rolls back all uploaded blobs when GateDO.putItem throws or reports duplicate race", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const realStub = freshStub("put-fail");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    // Case 1: putItem throws
    const throwingStub = {
      hasMessageId: () => realStub.hasMessageId("x"),
      shouldSendErrorAlert: (k: string) => realStub.shouldSendErrorAlert(k),
      putItem: async () => {
        throw new Error("DO write failure");
      },
    } as unknown as DurableObjectStub<GateDO>;

    const raw1 = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<put-throw@example.com>",
      text: "Two attachments",
      parts: [
        {
          filename: "b0.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("000"),
        },
        {
          filename: "b1.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("111"),
        },
      ],
    });
    const m1 = makeMockMessage({ to: "inbox@example.com", rawBytes: raw1 });
    await handleEmail(m1.message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub: throwingStub,
    });

    expect(m1.getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(2);
    expect(blobs.deleteCalls).toEqual([...blobs.putCalls]);
    expect(blobs.store.size).toBe(0);
    expect(loggedLines[0].errorCode).toBe("store_failed");

    // Case 2: putItem returns duplicate_message_id race
    loggedLines = [];
    const blobs2 = new MemoryBlobStore();
    const raceStub = {
      hasMessageId: async () => false,
      shouldSendErrorAlert: (k: string) => realStub.shouldSendErrorAlert(k),
      putItem: async () => ({ ok: false as const, errorCode: "duplicate_message_id" as const }),
    } as unknown as DurableObjectStub<GateDO>;

    const raw2 = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<put-race@example.com>",
      text: "One attachment",
      parts: [
        {
          filename: "c0.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("999"),
        },
      ],
    });
    const m2 = makeMockMessage({ to: "inbox@example.com", rawBytes: raw2 });
    await handleEmail(m2.message, testEnv, makeCtx(), {
      blobStore: blobs2,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub: raceStub,
    });

    expect(m2.getRejected()).toBe("Message rejected");
    expect(blobs2.putCalls).toHaveLength(1);
    expect(blobs2.deleteCalls).toEqual([...blobs2.putCalls]);
    expect(blobs2.store.size).toBe(0);
    expect(loggedLines[0].errorCode).toBe("duplicate_message_id");
  });

  it("ignores Telegram fetch errors so ingest still rejects cleanly", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("tg-throw");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => {
      throw new Error("Telegram down");
    });

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({ to: "vault@example.com" }),
        "",
        "Body",
      ].join("\r\n"),
    );
    const { message, getRejected } = makeMockMessage({
      to: "vault@example.com",
      rawBytes,
    });

    await expect(
      handleEmail(message, testEnv, makeCtx(), {
        blobStore: blobs,
        fetchFn: fetchFn as unknown as typeof fetch,
        doStub,
      }),
    ).resolves.toBeUndefined();

    expect(getRejected()).toBe("Message rejected");
    expect(loggedLines[0].errorCode).toBe("vault_not_configured");
  });

  it("rejects real RFC 2047 Message-ID differential without mocking PostalMime", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("mid-diff");
    const blobs = new MemoryBlobStore();

    const rawBytes = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "inbox@example.com",
          messageId: "=?UTF-8?Q?<encoded-id@example.com>?=",
        }),
        "",
        "Body",
      ].join("\r\n"),
    );

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(getRejected()).toBe("Message rejected");
    expect(loggedLines[0].errorCode).toBe("message_id_mismatch");
  });

  it("rejects malformed header block pre-auth without Telegram alert", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("bad-hdr-block");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const rawBytes = encoder.encode("From: owner@example.com\r\nNoBlankLine");
    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      blobStore: blobs,
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(fetchFn).not.toHaveBeenCalled();
    expect(loggedLines[0].errorCode).toBe("missing_header_terminator");
  });

  it("uploads attachment blobs sequentially (never concurrently)", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("seq-put");
    let inFlight = 0;
    let maxInFlight = 0;

    const seqStore: BlobStore = {
      async put() {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await Promise.resolve();
        await Promise.resolve();
        inFlight--;
      },
      async get() {
        return null;
      },
      async delete() {},
      async deleteMany() {},
    };

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<seq-1@example.com>",
      text: "Three attachments",
      parts: [
        { filename: "1.pdf", contentType: "application/pdf", disposition: "attachment", data: encoder.encode("a") },
        { filename: "2.pdf", contentType: "application/pdf", disposition: "attachment", data: encoder.encode("b") },
        { filename: "3.pdf", contentType: "application/pdf", disposition: "attachment", data: encoder.encode("c") },
      ],
    });

    const { message, getRejected } = makeMockMessage({ to: "inbox@example.com", rawBytes });
    await handleEmail(message, testEnv, makeCtx(), { blobStore: seqStore, doStub });
    expect(getRejected()).toBeNull();
    expect(maxInFlight).toBe(1);
  });

  it("handles stream errors during body read fail-closed with post-auth alert", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("stream-err");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    let pulls = 0;
    const headerChunk = encoder.encode(
      [...makeAuthHeaders({ to: "inbox@example.com" }), "", ""].join("\r\n"),
    );
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        if (pulls === 1) {
          controller.enqueue(headerChunk);
        } else {
          controller.error(new Error("Simulated stream failure"));
        }
      },
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      stream,
      rawSize: headerChunk.byteLength + 100,
    });

    await expect(
      handleEmail(message, testEnv, makeCtx(), {
        blobStore: blobs,
        fetchFn: fetchFn as unknown as typeof fetch,
        doStub,
      }),
    ).resolves.toBeUndefined();

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("stream_error");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("handles doStub.hasMessageId throwing fail-closed with post-auth alert", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const realStub = freshStub("has-mid-throw");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const throwingStub = {
      hasMessageId: async () => {
        throw new Error("DO RPC error");
      },
      shouldSendErrorAlert: (k: string) => realStub.shouldSendErrorAlert(k),
      putItem: (input: Parameters<GateDO["putItem"]>[0]) => realStub.putItem(input),
    } as unknown as DurableObjectStub<GateDO>;

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<has-mid-throw@example.com>",
      text: "Hello",
      parts: [
        {
          filename: "doc.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("pdf"),
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await expect(
      handleEmail(message, testEnv, makeCtx(), {
        blobStore: blobs,
        fetchFn: fetchFn as unknown as typeof fetch,
        doStub: throwingStub,
      }),
    ).resolves.toBeUndefined();

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(0);
    expect(loggedLines[0].errorCode).toBe("internal_error");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("rolls back uploaded blobs and rejects if sealInboxBody fails after upload", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("seal-body-fail");
    const blobs = new MemoryBlobStore();
    const fetchFn = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));

    const origEncrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    let encryptCalls = 0;
    vi.spyOn(crypto.subtle, "encrypt").mockImplementation(
      async (...args: Parameters<typeof crypto.subtle.encrypt>) => {
        encryptCalls++;
        // Calls 1 and 2 seal attachments #0 and #1; call 3 seals the email body.
        if (encryptCalls === 3) {
          throw new Error("Simulated body seal failure");
        }
        return origEncrypt(...args);
      },
    );

    const rawBytes = buildMultipartEmail({
      to: "inbox@example.com",
      messageId: "<seal-body-fail@example.com>",
      text: "Two attachments then body seal fails",
      parts: [
        {
          filename: "a0.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("000"),
        },
        {
          filename: "a1.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: encoder.encode("111"),
        },
      ],
    });

    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await expect(
      handleEmail(message, testEnv, makeCtx(), {
        blobStore: blobs,
        fetchFn: fetchFn as unknown as typeof fetch,
        doStub,
      }),
    ).resolves.toBeUndefined();

    expect(getRejected()).toBe("Message rejected");
    expect(blobs.putCalls).toHaveLength(2);
    expect(blobs.deleteCalls).toEqual([...blobs.putCalls]);
    expect(blobs.store.size).toBe(0);
    expect(loggedLines[0].errorCode).toBe("internal_error");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("rejects synchronously without throwing when parseConfig fails", async () => {
    const badEnv = makeTestEnv({ INBOX_KEY: "not-valid-base64!!" });
    const rawBytes = encoder.encode("From: owner@example.com\r\n\r\nBody");
    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await expect(handleEmail(message, badEnv, makeCtx())).resolves.toBeUndefined();
    expect(getRejected()).toBe("Message rejected");
    expect(loggedLines[0].errorCode).toBe("internal_error");
  });

  it("cancels Telegram alert fetch response body to avoid leaking subrequest connections", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("cancel-tg-body");
    let bodyCancelled = false;

    const fetchFn = vi.fn(async () => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode('{"ok":true}'));
        },
        cancel() {
          bodyCancelled = true;
        },
      });
      return new Response(body, { status: 200 });
    });

    const rawBytes = encoder.encode(
      [...makeAuthHeaders({ to: "vault@example.com" }), "", "Body"].join("\r\n"),
    );
    const { message, getRejected } = makeMockMessage({
      to: "vault@example.com",
      rawBytes,
    });

    await handleEmail(message, testEnv, makeCtx(), {
      fetchFn: fetchFn as unknown as typeof fetch,
      doStub,
    });

    expect(getRejected()).toBe("Message rejected");
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(bodyCancelled).toBe(true);
  });

  it("rejects synchronously without throwing when GATE_DO binding init fails", async () => {
    const badEnv = makeTestEnv({
      GATE_DO: {
        idFromName() {
          throw new Error("Simulated DO binding failure");
        },
      } as unknown as Env["GATE_DO"],
    });
    const rawBytes = encoder.encode("From: owner@example.com\r\n\r\nBody");
    const { message, getRejected } = makeMockMessage({
      to: "inbox@example.com",
      rawBytes,
    });

    await expect(handleEmail(message, badEnv, makeCtx())).resolves.toBeUndefined();
    expect(getRejected()).toBe("Message rejected");
    expect(loggedLines[0].errorCode).toBe("internal_error");
  });

  it("trims Telegram alert credentials, skips whitespace-only ones, and passes 5s AbortSignal", async () => {
    const doStub = freshStub("tg-trim-timeout");

    // 1. Whitespace-only token/chatId skips alert fetch entirely
    const wsEnv = makeTestEnv({
      NOTIFY_ON_ERRORS: "true",
      TELEGRAM_BOT_TOKEN: "   ",
      TELEGRAM_CHAT_ID: " 12345 ",
    });
    const fetchSkipped = vi.fn(async () => new Response('{"ok":true}', { status: 200 }));
    const m1 = makeMockMessage({
      to: "vault@example.com",
      rawBytes: encoder.encode(
        [...makeAuthHeaders({ to: "vault@example.com" }), "", "Body"].join("\r\n"),
      ),
    });
    await handleEmail(m1.message, wsEnv, makeCtx(), {
      fetchFn: fetchSkipped as unknown as typeof fetch,
      doStub,
    });
    expect(m1.getRejected()).toBe("Message rejected");
    expect(fetchSkipped).not.toHaveBeenCalled();

    // 2. Padded valid token/chatId uses trimmed values and passes AbortSignal
    const trimEnv = makeTestEnv({
      NOTIFY_ON_ERRORS: "true",
      TELEGRAM_BOT_TOKEN: "  bot-tok-123  ",
      TELEGRAM_CHAT_ID: "  -100999  ",
    });
    const doStub2 = freshStub("tg-trim-send");
    let capturedUrl = "";
    let capturedInit: RequestInit | undefined;
    const fetchSent = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedInit = init;
      return new Response('{"ok":true}', { status: 200 });
    });
    const m2 = makeMockMessage({
      to: "vault@example.com",
      rawBytes: encoder.encode(
        [...makeAuthHeaders({ to: "vault@example.com" }), "", "Body"].join("\r\n"),
      ),
    });
    await handleEmail(m2.message, trimEnv, makeCtx(), {
      fetchFn: fetchSent as unknown as typeof fetch,
      doStub: doStub2,
    });
    expect(fetchSent).toHaveBeenCalledTimes(1);
    expect(capturedUrl).toContain("/botbot-tok-123/sendMessage");
    const parsedBody = JSON.parse(String(capturedInit?.body)) as { chat_id: string };
    expect(parsedBody.chat_id).toBe("-100999");
    expect(capturedInit?.signal).toBeInstanceOf(AbortSignal);
  });

  it("normalizes email.date to ISO-8601 and falls back to createdAt ISO on invalid dates", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("date-normalize");
    const blobs = new MemoryBlobStore();
    const inboxKey = await importAesKey(decodeBase64(testEnv.INBOX_KEY), ["decrypt"]);

    // 1. Valid RFC 2822 date
    const validRaw = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "inbox@example.com",
          messageId: "<date-valid@example.com>",
          date: "Tue, 01 Dec 2026 10:30:45 +0200",
        }),
        "",
        "Hello valid date",
      ].join("\r\n"),
    );
    const m1 = makeMockMessage({ to: "inbox@example.com", rawBytes: validRaw });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m1.getRejected()).toBeNull();

    // 2. Unparseable Date header
    const invalidRaw = encoder.encode(
      [
        ...makeAuthHeaders({
          to: "inbox@example.com",
          messageId: "<date-invalid@example.com>",
          date: "not-a-real-date",
        }),
        "",
        "Hello invalid date",
      ].join("\r\n"),
    );
    const m2 = makeMockMessage({ to: "inbox@example.com", rawBytes: invalidRaw });
    await handleEmail(m2.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m2.getRejected()).toBeNull();

    const stored = await runInDurableObject(doStub, async (_instance, state) => {
      const items = state.storage.sql
        .exec<{
          id: string;
          created_at: number;
          metadata_json: string;
        }>("SELECT id, created_at, metadata_json FROM items ORDER BY id ASC")
        .toArray();
      const bodies = state.storage.sql
        .exec<{ item_id: string; body_json: string }>(
          "SELECT item_id, body_json FROM item_bodies",
        )
        .toArray();
      return { items, bodies };
    });

    expect(stored.items).toHaveLength(2);
    const bodyMap = new Map(stored.bodies.map((b) => [b.item_id, b.body_json]));

    const meta1 = JSON.parse(stored.items[0].metadata_json) as ItemMetadata;
    const content1 = JSON.parse(
      await openInboxBody(
        inboxKey,
        stored.items[0].id,
        JSON.parse(bodyMap.get(stored.items[0].id)!) as SealedBodyEnvelope,
      ),
    ) as ItemContent;
    expect(meta1.date).toBe("2026-12-01T08:30:45.000Z");
    expect(content1.headers.date).toBe("2026-12-01T08:30:45.000Z");

    const meta2 = JSON.parse(stored.items[1].metadata_json) as ItemMetadata;
    const content2 = JSON.parse(
      await openInboxBody(
        inboxKey,
        stored.items[1].id,
        JSON.parse(bodyMap.get(stored.items[1].id)!) as SealedBodyEnvelope,
      ),
    ) as ItemContent;
    const expectedFallback = new Date(stored.items[1].created_at).toISOString();
    expect(meta2.date).toBe(expectedFallback);
    expect(content2.headers.date).toBe(expectedFallback);
  });

  it("seals vault email summary, body, and PDF attachment blob with wrapped per-item Item Key after setup", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("vault-ingest-sealed");
    const blobs = new MemoryBlobStore();

    // Generate RSA-OAEP-2048 keypair and complete setup on the DO.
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

    await doStub.completeSetup({
      publicKeyJwk: { kty: "RSA", alg: "RSA-OAEP-256", n: pubJwk.n, e: pubJwk.e },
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

    const pdfBytes = encoder.encode("%PDF-1.7\nConfidential invoice #42\n%%EOF");
    const mid = "<vault-invoice-1@example.com>";
    const rawBytes = buildMultipartEmail({
      to: "vault+tax+invoice@example.com",
      subject: "Invoice 2026-042",
      messageId: mid,
      text: "---------- Forwarded message ---------\nFrom: Acme Billing <billing@acme.example>\n\nAttached invoice.",
      parts: [
        {
          filename: "invoice-42.pdf",
          contentType: "application/pdf",
          disposition: "attachment",
          data: pdfBytes,
        },
      ],
    });

    const m1 = makeMockMessage({
      to: "vault+tax+invoice@example.com",
      rawBytes,
    });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m1.getRejected()).toBeNull();

    const stored = await runInDurableObject(doStub, async (_instance, state) => {
      const items = state.storage.sql
        .exec<{
          id: string;
          collection: string;
          tags_json: string;
          metadata_json: string | null;
          summary_json: string | null;
          attachment_count: number;
        }>("SELECT id, collection, tags_json, metadata_json, summary_json, attachment_count FROM items")
        .toArray();
      const bodies = state.storage.sql
        .exec<{ item_id: string; body_json: string }>(
          "SELECT item_id, body_json FROM item_bodies",
        )
        .toArray();
      return { items, bodies };
    });

    expect(stored.items).toHaveLength(1);
    const row = stored.items[0];
    expect(row.collection).toBe("vault");
    expect(JSON.parse(row.tags_json)).toEqual(["tax", "invoice"]);
    expect(row.metadata_json).toBeNull();
    expect(row.summary_json).not.toBeNull();
    expect(row.attachment_count).toBe(1);

    // Verify R2 holds ciphertext only under vault/<id>/0 (no plaintext PDF header).
    const blobKey = `vault/${row.id}/0`;
    const ciphertext = await blobs.get(blobKey);
    expect(ciphertext).not.toBeNull();
    expect(new TextDecoder().decode(ciphertext!)).not.toContain("%PDF-");

    // Unwrap Item Key with RSA private key and decrypt summary, body, and PDF blob.
    const summaryEnv = JSON.parse(row.summary_json!) as SealedSummaryEnvelope;
    expect(summaryEnv.alg).toBe("RSA-OAEP-256+A256GCM");
    const rawItemKey = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        kp.privateKey,
        fromBase64Url(summaryEnv.wrappedKey),
      ),
    );
    const itemKey = await importAesKey(rawItemKey, ["decrypt"]);

    const summary = JSON.parse(
      await openVaultSummary(itemKey, row.id, summaryEnv),
    ) as ItemMetadata;
    expect(summary.subject).toBe("Invoice 2026-042");
    expect(summary.forwarded_from).toBe("Acme Billing <billing@acme.example>");
    expect(summary.attachments).toHaveLength(1);
    expect(summary.attachments[0].filename).toBe("invoice-42.pdf");

    const bodyEnv = JSON.parse(stored.bodies[0].body_json) as SealedBodyEnvelope;
    expect(bodyEnv.alg).toBe("RSA-OAEP-256+A256GCM");
    const content = JSON.parse(
      await openVaultBody(itemKey, row.id, bodyEnv),
    ) as ItemContent;
    expect(content.text).toContain("Attached invoice.");
    expect(content.attachments[0].blob_key).toBe(blobKey);

    const attPlain = await openBytes(
      itemKey,
      fromBase64Url(content.attachments[0].iv),
      ciphertext!,
      buildAad({
        alg: "RSA-OAEP-256+A256GCM",
        id: row.id,
        collection: "vault",
        part: "att:0",
      }),
    );
    expect(attPlain).toEqual(pdfBytes);

    // Duplicate vault Message-ID rejects cleanly with duplicate_message_id.
    const mDup = makeMockMessage({
      to: "vault+tax@example.com",
      rawBytes: buildMultipartEmail({
        to: "vault+tax@example.com",
        subject: "Invoice 2026-042 dup",
        messageId: mid,
        text: "dup",
      }),
    });
    await handleEmail(mDup.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mDup.getRejected()).toBe("Message rejected");
    expect(loggedLines[loggedLines.length - 1].errorCode).toBe("duplicate_message_id");

    // Same Message-ID is scoped per collection (mid:inbox: vs mid:vault:).
    const mInbox = makeMockMessage({
      to: "inbox+tax@example.com",
      rawBytes: buildMultipartEmail({
        to: "inbox+tax@example.com",
        subject: "Invoice copy",
        messageId: mid,
        text: "inbox copy",
      }),
    });
    await handleEmail(mInbox.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mInbox.getRejected()).toBeNull();
  });
});
