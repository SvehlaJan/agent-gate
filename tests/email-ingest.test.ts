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
    AI: undefined,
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
  from?: string;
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
    from: opts.from ?? "owner@example.com",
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
        has_markdown: true,
        markdown_status: "inline_text",
      },
      {
        index: 1,
        filename: "receipt.pdf",
        content_type: "application/pdf",
        size: pdfBytes.byteLength,
        has_markdown: false,
        markdown_status: "failed",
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("duplicate_message_id");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("blob_put_failed");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("store_failed");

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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("duplicate_message_id");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("internal_error");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("internal_error");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("internal_error");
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
    expect(loggedLines.find((l) => l.event === "email.ingest")?.errorCode).toBe("internal_error");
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

describe("Inbound message/rfc822 unwrapping (Thunderbird forwards)", () => {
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

  function buildInnerEml(opts: {
    from?: string;
    to?: string;
    subject?: string;
    date?: string;
    messageId?: string | null;
    text?: string;
    attachments?: Array<{
      filename: string;
      contentType: string;
      disposition?: string;
      data: Uint8Array;
      contentId?: string;
    }>;
  }): string {
    const headers = [
      `From: ${opts.from ?? '"Acme Shop" <orders@acme.example>'}`,
      `To: ${opts.to ?? "owner@example.com"}`,
      `Subject: ${opts.subject ?? "Order Confirmation"}`,
      `Date: ${opts.date ?? "Wed, 10 May 2023 09:30:00 +0000"}`,
    ];
    if (opts.messageId !== null) {
      headers.push(`Message-ID: ${opts.messageId ?? `<inner-${++seq}@acme.example>`}`);
    }
    if (!opts.attachments || opts.attachments.length === 0) {
      return [
        ...headers,
        "MIME-Version: 1.0",
        'Content-Type: text/plain; charset="utf-8"',
        "",
        opts.text ?? "Original inner body.",
        "",
      ].join("\r\n");
    }
    const boundary = `----=_InnerBound_${++seq}`;
    const lines = [
      ...headers,
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary="${boundary}"`,
      "",
      `--${boundary}`,
      'Content-Type: text/plain; charset="utf-8"',
      "",
      opts.text ?? "See attachment.",
    ];
    for (const att of opts.attachments) {
      const isRfc822 = att.contentType.split(";")[0].trim().toLowerCase() === "message/rfc822";
      lines.push(
        `--${boundary}`,
        `Content-Type: ${att.contentType}; name="${att.filename}"`,
        `Content-Disposition: ${att.disposition ?? "attachment"}; filename="${att.filename}"`,
      );
      if (att.contentId) {
        lines.push(`Content-ID: ${att.contentId}`);
      }
      if (isRfc822) {
        lines.push("", decoder.decode(att.data));
      } else {
        lines.push("Content-Transfer-Encoding: base64", "", encodeBase64(att.data));
      }
    }
    lines.push(`--${boundary}--`, "");
    return lines.join("\r\n");
  }

  function buildThunderbirdForward(opts: {
    to: string;
    messageId?: string;
    subject?: string;
    text?: string;
    html?: string;
    emlParts: Array<{ filename: string; raw: string; disposition?: string }>;
    extraParts?: Array<{
      filename: string;
      contentType: string;
      disposition?: string;
      data: Uint8Array;
      contentId?: string;
    }>;
  }): Uint8Array {
    const boundary = `----=_TbOuter_${++seq}`;
    const lines = [
      ...makeAuthHeaders({
        to: opts.to,
        subject: opts.subject ?? "[Fwd: Messages]",
        messageId: opts.messageId ?? `<tb-outer-${++seq}@example.com>`,
        contentType: `multipart/mixed; boundary="${boundary}"`,
      }),
      "",
    ];
    if (opts.text !== undefined) {
      lines.push(
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        "",
        opts.text,
      );
    }
    if (opts.html !== undefined) {
      lines.push(
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        "",
        opts.html,
      );
    }
    for (const part of opts.emlParts) {
      lines.push(
        `--${boundary}`,
        `Content-Type: message/rfc822; name="${part.filename}"`,
        `Content-Disposition: ${part.disposition ?? "attachment"}; filename="${part.filename}"`,
        "",
        part.raw,
      );
    }
    for (const extra of opts.extraParts ?? []) {
      lines.push(
        `--${boundary}`,
        `Content-Type: ${extra.contentType}; name="${extra.filename}"`,
        `Content-Disposition: ${extra.disposition ?? "attachment"}; filename="${extra.filename}"`,
      );
      if (extra.contentId) {
        lines.push(`Content-ID: ${extra.contentId}`);
      }
      lines.push("Content-Transfer-Encoding: base64", "", encodeBase64(extra.data));
    }
    lines.push(`--${boundary}--`, "");
    return encoder.encode(lines.join("\r\n"));
  }

  async function readAllItems(doStub: DurableObjectStub<GateDO>) {
    return runInDurableObject(doStub, async (_instance, state) => {
      const items = state.storage.sql
        .exec<{
          id: string;
          collection: string;
          tags_json: string;
          metadata_json: string | null;
          summary_json: string | null;
          attachment_count: number;
        }>("SELECT id, collection, tags_json, metadata_json, summary_json, attachment_count FROM items ORDER BY id ASC")
        .toArray();
      const bodies = state.storage.sql
        .exec<{ item_id: string; body_json: string }>(
          "SELECT item_id, body_json FROM item_bodies ORDER BY item_id ASC",
        )
        .toArray();
      return { items, bodies };
    });
  }

  async function setupTestVault(doStub: DurableObjectStub<GateDO>) {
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
      key_ops: ["encrypt"],
      ext: true,
    };
    await doStub.completeSetup({
      publicKeyJwk,
      kdfParams: {
        v: 1,
        alg: "PBKDF2-SHA256",
        salt: toBase64Url(new Uint8Array(16).fill(4)),
        iterations: LIMITS.PBKDF2_ITERATIONS,
      },
      authKeyHash: await sha256Base64Url(new Uint8Array(32).fill(5)),
      wrappedPrivateKey: {
        v: 1,
        alg: "A256GCM",
        format: "pkcs8",
        iv: toBase64Url(new Uint8Array(12).fill(6)),
        wrappedKey: toBase64Url(new Uint8Array(64).fill(7)),
      },
    });
    return kp;
  }

  it("unwraps single Thunderbird HTML-empty forward (and inline disposition) into inbox with inner metadata and R2 PDF", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("tb-unwrap-single");
    const blobs = new MemoryBlobStore();
    const pdfBytes = encoder.encode("%PDF-1.4\nAcme Receipt\n%%EOF");
    const inner = buildInnerEml({
      from: '"Acme Shop" <orders@acme.example>',
      subject: "Order #7788",
      date: "Wed, 10 May 2023 09:30:00 +0000",
      messageId: "<acme-7788@acme.example>",
      text: "Thank you for your order!",
      attachments: [
        { filename: "acme-7788.pdf", contentType: "application/pdf", data: pdfBytes },
      ],
    });

    const rawBytes = buildThunderbirdForward({
      to: "inbox+shopping@example.com",
      html: '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><p><br>&nbsp;</p></body></html>',
      emlParts: [{ filename: "Order #7788.eml", raw: inner }],
    });

    const m1 = makeMockMessage({ to: "inbox+shopping@example.com", rawBytes });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m1.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(1);
    const row = stored.items[0];
    expect(row.collection).toBe("inbox");
    expect(JSON.parse(row.tags_json)).toEqual(["shopping"]);
    expect(row.attachment_count).toBe(1);
    const meta = JSON.parse(row.metadata_json!) as ItemMetadata;
    expect(meta.from).toBe("Acme Shop <orders@acme.example>");
    expect(meta.subject).toBe("Order #7788");
    expect(meta.forwarded_date).toBe("2023-05-10T09:30:00.000Z");
    expect(meta.attachments[0].filename).toBe("acme-7788.pdf");

    const ciphertext = await blobs.get(`inbox/${row.id}/0`);
    expect(ciphertext).not.toBeNull();
    expect(decoder.decode(ciphertext!)).not.toContain("%PDF-1.4");

    const log = loggedLines[loggedLines.length - 1];
    expect(log.event).toBe("email.ingest");
    expect(log.outcome).toBe("ok");
    expect(log.itemCount).toBe(1);
    expect(log.itemId).toBe(row.id);
    expect(log.skippedCount).toBe(0);
    expect(log.attachmentCount).toBe(1);
    expect(log.tagCount).toBe(1);

    // Content-Disposition: inline on message/rfc822 also unwraps cleanly.
    const innerInline = buildInnerEml({
      subject: "Inline Forwarded",
      messageId: "<inline-eml@acme.example>",
    });
    const mInline = makeMockMessage({
      to: "inbox+shopping@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox+shopping@example.com",
        text: "   \r\n\t ",
        emlParts: [{ filename: "inline.eml", raw: innerInline, disposition: "inline" }],
      }),
    });
    await handleEmail(mInline.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mInline.getRejected()).toBeNull();
    const afterInline = await readAllItems(doStub);
    expect(afterInline.items).toHaveLength(2);
    const inlineMeta = JSON.parse(afterInline.items[1].metadata_json!) as ItemMetadata;
    expect(inlineMeta.subject).toBe("Inline Forwarded");
  });

  it("unwraps Proton Mail Bridge literal 'Empty Message' placeholder but not notes that follow it", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("tb-unwrap-bridge-placeholder");
    const blobs = new MemoryBlobStore();

    const emlParts = [1, 2, 3].map((n) => ({
      filename: `job-${n}.eml`,
      raw: buildInnerEml({
        subject: `Role #${n}`,
        messageId: `<role-${n}@jobs.example>`,
        text: `Job description ${n}`,
      }),
    }));

    const mBridge = makeMockMessage({
      to: "inbox+linkedin+jobs@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox+linkedin+jobs@example.com",
        subject: "Fwd: Role #1",
        text: "Empty Message",
        emlParts,
      }),
    });
    await handleEmail(mBridge.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mBridge.getRejected()).toBeNull();

    const afterBridge = await readAllItems(doStub);
    expect(afterBridge.items).toHaveLength(3);
    const bridgeSubjects = afterBridge.items
      .map((r) => (JSON.parse(r.metadata_json!) as ItemMetadata).subject)
      .sort();
    expect(bridgeSubjects).toEqual(["Role #1", "Role #2", "Role #3"]);
    for (const row of afterBridge.items) {
      expect(JSON.parse(row.tags_json)).toEqual(["linkedin", "jobs"]);
    }
    const bridgeLog = loggedLines[loggedLines.length - 1];
    expect(bridgeLog.event).toBe("email.ingest");
    expect(bridgeLog.outcome).toBe("ok");
    expect(bridgeLog.itemCount).toBe(3);

    // Extra text after "Empty Message" must NOT unwrap.
    const mNote = makeMockMessage({
      to: "inbox+linkedin+jobs@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox+linkedin+jobs@example.com",
        subject: "Fwd: With note",
        text: "Empty Message\nActual note",
        emlParts: [
          {
            filename: "noted.eml",
            raw: buildInnerEml({
              subject: "Should stay attached",
              messageId: "<noted@jobs.example>",
            }),
          },
        ],
      }),
    });
    await handleEmail(mNote.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mNote.getRejected()).toBeNull();
    const afterNote = await readAllItems(doStub);
    expect(afterNote.items).toHaveLength(4);
    const noteMeta = JSON.parse(afterNote.items[3].metadata_json!) as ItemMetadata;
    expect(noteMeta.subject).toBe("Fwd: With note");
    expect(noteMeta.attachments).toHaveLength(1);
  });

  it("unwraps multi-select vault batch into 3 decryptable items with one aggregate log line", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("tb-unwrap-vault-batch");
    const kp = await setupTestVault(doStub);
    const blobs = new MemoryBlobStore();

    const emlParts = [1, 2, 3].map((n) => ({
      filename: `tax-${n}.eml`,
      raw: buildInnerEml({
        from: `"Tax ${n}" <tax${n}@gov.example>`,
        subject: `Tax Notice #${n}`,
        date: `2024-0${n}-15T10:00:00Z`,
        messageId: `<tax-notice-${n}@gov.example>`,
        text: `Notice body ${n}`,
        attachments: [
          {
            filename: `notice-${n}.pdf`,
            contentType: "application/pdf",
            data: encoder.encode(`%PDF-1.4\nNotice ${n}\n%%EOF`),
          },
        ],
      }),
    }));

    const m = makeMockMessage({
      to: "vault+tax@example.com",
      rawBytes: buildThunderbirdForward({
        to: "vault+tax@example.com",
        html: "<body><p><br></p></body>",
        emlParts,
      }),
    });
    await handleEmail(m.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(3);
    const subjects: string[] = [];
    for (const row of stored.items) {
      expect(row.collection).toBe("vault");
      expect(JSON.parse(row.tags_json)).toEqual(["tax"]);
      expect(row.metadata_json).toBeNull();
      expect(row.attachment_count).toBe(1);
      const summaryEnv = JSON.parse(row.summary_json!) as SealedSummaryEnvelope;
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
      subjects.push(summary.subject);
      const bodyRow = stored.bodies.find((b) => b.item_id === row.id)!;
      const body = JSON.parse(
        await openVaultBody(itemKey, row.id, JSON.parse(bodyRow.body_json) as SealedBodyEnvelope),
      ) as ItemContent;
      expect(body.attachments).toHaveLength(1);
      const attCipher = await blobs.get(`vault/${row.id}/0`);
      expect(attCipher).not.toBeNull();
      expect(decoder.decode(attCipher!)).not.toContain("%PDF-1.4");
    }
    expect(subjects.sort()).toEqual(["Tax Notice #1", "Tax Notice #2", "Tax Notice #3"]);

    const log = loggedLines[loggedLines.length - 1];
    expect(log.event).toBe("email.ingest");
    expect(log.outcome).toBe("ok");
    expect(log.collection).toBe("vault");
    expect(log.itemCount).toBe(3);
    expect(log.itemId).toBeUndefined();
    expect(log.skippedCount).toBe(0);
    expect(log.attachmentCount).toBe(3);
  });

  it("does NOT unwrap when outer body has text, when mixed with non-.eml attachment, and stops at depth 1", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("tb-unwrap-neg");
    const blobs = new MemoryBlobStore();

    // 1. Non-empty outer text prevents unwrapping.
    const inner1 = buildInnerEml({
      subject: "Attached Ref",
      messageId: "<ref-1@example.com>",
    });
    const mWithText = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        subject: "FYI see attached",
        text: "Here is the reference email.",
        emlParts: [{ filename: "ref.eml", raw: inner1 }],
      }),
    });
    await handleEmail(mWithText.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mWithText.getRejected()).toBeNull();

    // 2. Empty body + .eml + real PDF prevents unwrapping (nothing lost).
    const mMixed = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        subject: "Mixed Wrapper",
        emlParts: [{ filename: "ref2.eml", raw: buildInnerEml({ messageId: "<ref-2@example.com>" }) }],
        extraParts: [
          {
            filename: "extra.pdf",
            contentType: "application/pdf",
            disposition: "attachment",
            data: encoder.encode("%PDF-1.4\nextra\n%%EOF"),
          },
        ],
      }),
    });
    await handleEmail(mMixed.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mMixed.getRejected()).toBeNull();

    // 3. Depth 2 nested message/rfc822 stays a downloadable attachment on the depth-1 item.
    const innerDepth2 = buildInnerEml({
      subject: "Deep Nested",
      messageId: "<deep-2@example.com>",
      text: "Deep body",
    });
    const innerDepth1 = buildInnerEml({
      subject: "Outer Wrapped",
      messageId: "<depth-1@example.com>",
      text: "",
      attachments: [
        {
          filename: "nested.eml",
          contentType: "message/rfc822",
          data: encoder.encode(innerDepth2),
        },
      ],
    });
    const mDepth2 = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [{ filename: "depth1.eml", raw: innerDepth1 }],
      }),
    });
    await handleEmail(mDepth2.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(mDepth2.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(3);
    const metas = stored.items.map((r) => JSON.parse(r.metadata_json!) as ItemMetadata);
    expect(metas[0].subject).toBe("FYI see attached");
    expect(metas[0].attachments).toHaveLength(1);
    expect(metas[1].subject).toBe("Mixed Wrapper");
    expect(metas[1].attachments).toHaveLength(2);
    expect(metas[2].subject).toBe("Outer Wrapped");
    expect(metas[2].attachments).toHaveLength(1);
    expect(metas[2].attachments[0].filename).toBe("nested.eml");
  });

  it("handles duplicate skipping, all-duplicate rejection with Telegram alert, and SHA-256 fallback", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("tb-unwrap-dedup");
    const blobs = new MemoryBlobStore();
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    const emlA = buildInnerEml({ subject: "Item A", messageId: "<dup-a@example.com>" });
    const emlB = buildInnerEml({ subject: "Item B", messageId: "<dup-b@example.com>" });

    // Initial single forward stores A.
    const m1 = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [{ filename: "a.eml", raw: emlA }],
      }),
    });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(m1.getRejected()).toBeNull();
    expect(alerts).toHaveLength(0);

    // Re-forwarding A alone (all duplicates) rejects + alerts Telegram.
    const mDupAll = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [{ filename: "a.eml", raw: emlA }],
      }),
    });
    await handleEmail(mDupAll.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(mDupAll.getRejected()).toBe("Message rejected");
    const dupLog = loggedLines[loggedLines.length - 1];
    expect(dupLog.errorCode).toBe("duplicate_message_id");
    expect(dupLog.itemCount).toBe(0);
    expect(dupLog.skippedCount).toBe(1);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toContain("duplicate_message_id");

    // Multi-forward [A, B] skips A and stores B cleanly (no reject).
    const mMixedDup = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [
          { filename: "a.eml", raw: emlA },
          { filename: "b.eml", raw: emlB },
        ],
      }),
    });
    await handleEmail(mMixedDup.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(mMixedDup.getRejected()).toBeNull();
    const partialDupLog = loggedLines[loggedLines.length - 1];
    expect(partialDupLog.outcome).toBe("ok");
    expect(partialDupLog.itemCount).toBe(1);
    expect(partialDupLog.skippedCount).toBe(1);
    expect((await readAllItems(doStub)).items).toHaveLength(2);

    // Missing inner Message-ID uses deterministic SHA-256 fallback.
    const noMid = buildInnerEml({ subject: "No MID", messageId: null, text: "Unique body" });
    const mNoMid1 = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [{ filename: "nomid.eml", raw: noMid }],
      }),
    });
    await handleEmail(mNoMid1.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(mNoMid1.getRejected()).toBeNull();

    const mNoMid2 = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [{ filename: "nomid.eml", raw: noMid }],
      }),
    });
    await handleEmail(mNoMid2.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(mNoMid2.getRejected()).toBe("Message rejected");
    expect(loggedLines[loggedLines.length - 1].errorCode).toBe("duplicate_message_id");
  });

  it("continues on per-item validation errors and aborts early on 5xx storage outages", async () => {
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("tb-unwrap-partial");
    const blobs = new MemoryBlobStore();
    const alerts: string[] = [];
    const tgFetch = vi.fn(async (_u: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      alerts.push(parsed.text ?? "");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;

    const valid1 = buildInnerEml({ subject: "Valid 1", messageId: "<p-1@example.com>" });
    const bad = "not an email at all";
    const valid3 = buildInnerEml({ subject: "Valid 3", messageId: "<p-3@example.com>" });

    const mValFail = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [
          { filename: "1.eml", raw: valid1 },
          { filename: "2.eml", raw: bad },
          { filename: "3.eml", raw: valid3 },
        ],
      }),
    });
    await handleEmail(mValFail.message, testEnv, makeCtx(), { blobStore: blobs, doStub, fetchFn: tgFetch });
    expect(mValFail.getRejected()).toBe("Message rejected");
    expect((await readAllItems(doStub)).items).toHaveLength(2);
    const valLog = loggedLines[loggedLines.length - 1];
    expect(valLog.errorCode).toBe("parse_error");
    expect(valLog.itemCount).toBe(2);
    expect(valLog.failedCount).toBe(1);
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toContain("parse_error");

    // 5xx blob_put_failed on #2 keeps #1, rolls back #2, and aborts before #3.
    const doStub2 = freshStub("tb-unwrap-5xx");
    const blobs2 = new MemoryBlobStore();
    blobs2.failOnPutKeyIndex = 1;
    const withPdf = (n: number) =>
      buildInnerEml({
        subject: `PDF ${n}`,
        messageId: `<pdf-${n}@example.com>`,
        attachments: [
          {
            filename: `doc-${n}.pdf`,
            contentType: "application/pdf",
            data: encoder.encode(`%PDF-1.4\nDoc ${n}\n%%EOF`),
          },
        ],
      });

    const m5xx = makeMockMessage({
      to: "inbox@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox@example.com",
        emlParts: [
          { filename: "p1.eml", raw: withPdf(1) },
          { filename: "p2.eml", raw: withPdf(2) },
          { filename: "p3.eml", raw: withPdf(3) },
        ],
      }),
    });
    await handleEmail(m5xx.message, testEnv, makeCtx(), { blobStore: blobs2, doStub: doStub2, fetchFn: tgFetch });
    expect(m5xx.getRejected()).toBe("Message rejected");
    expect((await readAllItems(doStub2)).items).toHaveLength(1);
    expect(blobs2.putCalls).toHaveLength(2);
    const fail5xxLog = loggedLines[loggedLines.length - 1];
    expect(fail5xxLog.errorCode).toBe("blob_put_failed");
    expect(fail5xxLog.itemCount).toBe(1);
    expect(fail5xxLog.failedCount).toBe(1);
    expect(alerts).toHaveLength(2);
    expect(alerts[1]).toContain("blob_put_failed");
  });

  it("strips leaked X-Pm-* header prefixes from unwrapped inner HTML emails", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("tb-unwrap-xpm-strip");
    const blobs = new MemoryBlobStore();

    const innerWithLeak = [
      'From: "LinkedIn Job Alerts" <jobalerts-noreply@linkedin.com>',
      "To: owner@example.com",
      "Subject: Avenga Android Engineer",
      "Date: Mon, 28 Dec 2026 08:47:56 +0000",
      "Message-ID: <li-leak@linkedin.example>",
      "MIME-Version: 1.0",
      "Content-Type: text/html; charset=utf-8",
      "X-Long-Header: abcdef",
      "wNj0DcNNUzs1JnIlX-Pm-Origin: external",
      "X-Pm-Transfer-Encryption: TLSv1.3",
      "X-Pm-List-Identifier: @jobalerts-noreply@linkedin.com",
      "",
      "<html><body><p>Job alert</p></body></html>",
      "",
    ].join("\r\n");

    const m = makeMockMessage({
      to: "inbox+linkedin@example.com",
      rawBytes: buildThunderbirdForward({
        to: "inbox+linkedin@example.com",
        text: "Empty Message",
        emlParts: [{ filename: "alert.eml", raw: innerWithLeak }],
      }),
    });
    await handleEmail(m.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(1);
    const inboxKey = await importAesKey(
      decodeBase64(testEnv.INBOX_KEY),
      ["decrypt"],
    );
    const bodyEnv = JSON.parse(stored.bodies[0].body_json) as SealedBodyEnvelope;
    const content = JSON.parse(
      await openInboxBody(inboxKey, stored.items[0].id, bodyEnv),
    ) as ItemContent;
    expect(content.html).not.toBeNull();
    expect(content.html!.startsWith("<html")).toBe(true);
    expect(content.html!).not.toContain("X-Pm-Origin");
    expect(content.html!).toContain("Job alert");
  });
});

describe("handleEmail — Proton auto-forward (inbox only)", () => {
  const OWNER = "owner@example.com";

  async function readAllItems(doStub: DurableObjectStub<GateDO>) {
    return runInDurableObject(doStub, async (_instance, state) => {
      const items = state.storage.sql
        .exec<{
          id: string;
          collection: string;
          tags_json: string;
          metadata_json: string | null;
          summary_json: string | null;
          attachment_count: number;
        }>("SELECT id, collection, tags_json, metadata_json, summary_json, attachment_count FROM items ORDER BY id ASC")
        .toArray();
      const bodies = state.storage.sql
        .exec<{ item_id: string; body_json: string }>(
          "SELECT item_id, body_json FROM item_bodies ORDER BY item_id ASC",
        )
        .toArray();
      return { items, bodies };
    });
  }

  function buildProtonAutoForwardRaw(opts: {
    envelopeFrom: string;
    fromHeader?: string;
    toHeader?: string;
    subject?: string;
    date?: string;
    messageId?: string;
    body?: string;
    contentType?: string;
    xPmForwardedFrom?: string;
  }): Uint8Array {
    const mailFrom = opts.envelopeFrom;
    const spf = `spf=pass smtp.helo=mail-43164.protonmail.ch; spf=pass smtp.mailfrom="${mailFrom}"; arc=fail smtp.remote-ip=185.70.43.164; dmarc=fail header.from=vendor.example`;
    const headers = [
      `ARC-Authentication-Results: i=2; mx.cloudflare.net; ${spf}`,
      `Authentication-Results: mx.cloudflare.net; ${spf}`,
      `X-Pm-Forwarded-From: ${opts.xPmForwardedFrom ?? OWNER}`,
      `From: ${opts.fromHeader ?? "Job Alerts <jobalerts@vendor.example>"}`,
      `To: ${opts.toHeader ?? OWNER}`,
      `Message-ID: ${opts.messageId ?? `<af-${++seq}@vendor.example>`}`,
      `Subject: ${opts.subject ?? "New role match"}`,
      `Date: ${opts.date ?? "Thu, 31 Dec 2026 08:47:57 +0000"}`,
      "MIME-Version: 1.0",
      `Content-Type: ${opts.contentType ?? "text/plain; charset=utf-8"}`,
    ];
    return encoder.encode(
      headers.join("\r\n") + "\r\n\r\n" + (opts.body ?? "Hello from auto-forward\r\n"),
    );
  }

  it("ingests auto-forwarded mail into inbox with formatted sender, Date fallback, and Message-ID dedup", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("proton-af-inbox");
    const blobs = new MemoryBlobStore();
    const to = "inbox+linkedin+jobs@example.com";
    const envFrom =
      "owner=example.com+inbox+linkedin+jobs=example.com@forward.protonmail.ch";
    const raw = buildProtonAutoForwardRaw({
      envelopeFrom: envFrom,
      messageId: "<af-dedup-1@vendor.example>",
    });

    const m1 = makeMockMessage({ from: envFrom, to, rawBytes: raw });
    await handleEmail(m1.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m1.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(1);
    expect(stored.items[0].collection).toBe("inbox");
    expect(JSON.parse(stored.items[0].tags_json)).toEqual(["linkedin", "jobs"]);

    const meta = JSON.parse(stored.items[0].metadata_json!) as ItemMetadata;
    expect(meta.from).toBe("Job Alerts <jobalerts@vendor.example>");
    expect(meta.forwarded_from).toBeNull();
    expect(meta.forwarded_date).toBe("2026-12-31T08:47:57.000Z");

    const inboxKey = await importAesKey(decodeBase64(testEnv.INBOX_KEY), ["decrypt"]);
    const bodyEnv = JSON.parse(stored.bodies[0].body_json) as SealedBodyEnvelope;
    const content = JSON.parse(
      await openInboxBody(inboxKey, stored.items[0].id, bodyEnv),
    ) as ItemContent;
    expect(content.headers.from).toBe("Job Alerts <jobalerts@vendor.example>");
    expect(content.headers.to).toBe(to);

    // Duplicate retry rejects cleanly.
    const m2 = makeMockMessage({ from: envFrom, to, rawBytes: raw });
    await handleEmail(m2.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m2.getRejected()).toBe("Message rejected");
    expect((await readAllItems(doStub)).items).toHaveLength(1);
  });

  it("rejects Proton auto-forward to vault pre-auth without Telegram alert", async () => {
    const alerts: string[] = [];
    const tgFetch: typeof fetch = async (_input, init) => {
      alerts.push(String(init?.body ?? ""));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const testEnv = makeTestEnv({ NOTIFY_ON_ERRORS: "true" });
    const doStub = freshStub("proton-af-vault");
    const blobs = new MemoryBlobStore();
    const to = "vault+tax@example.com";
    const envFrom = "owner=example.com+vault+tax=example.com@forward.protonmail.ch";
    const raw = buildProtonAutoForwardRaw({ envelopeFrom: envFrom });

    const logged: Array<Record<string, unknown>> = [];
    const logSpy = vi.spyOn(console, "log").mockImplementation((line) => {
      try {
        logged.push(JSON.parse(String(line)));
      } catch {
        // ignore non-JSON
      }
    });
    try {
      const m = makeMockMessage({ from: envFrom, to, rawBytes: raw });
      await handleEmail(m.message, testEnv, makeCtx(), {
        blobStore: blobs,
        doStub,
        fetchFn: tgFetch,
      });
      expect(m.getRejected()).toBe("Message rejected");
    } finally {
      logSpy.mockRestore();
    }

    expect((await readAllItems(doStub)).items).toHaveLength(0);
    expect(alerts).toHaveLength(0);
    expect(logged.at(-1)?.errorCode).toBe("auto_forward_inbox_only");
  });

  it("does not unwrap empty-body message/rfc822 attachments on Proton auto-forward", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("proton-af-no-unwrap");
    const blobs = new MemoryBlobStore();
    const to = "inbox+jobs@example.com";
    const envFrom = "owner=example.com+inbox+jobs=example.com@forward.protonmail.ch";
    const spf = `spf=pass smtp.helo=mail.protonmail.ch; spf=pass smtp.mailfrom="${envFrom}"`;
    const innerEml = [
      "From: inner@vendor.example",
      "To: owner@example.com",
      "Subject: Inner message",
      "Date: Thu, 31 Dec 2026 08:00:00 +0000",
      "Message-ID: <inner-af@vendor.example>",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Should stay attached.",
      "",
    ].join("\r\n");

    const boundary = "af-bnd-1";
    const raw = encoder.encode(
      [
        `ARC-Authentication-Results: i=2; mx.cloudflare.net; ${spf}`,
        `Authentication-Results: mx.cloudflare.net; ${spf}`,
        `X-Pm-Forwarded-From: ${OWNER}`,
        "From: sender@vendor.example",
        `To: ${OWNER}`,
        "Message-ID: <outer-af@vendor.example>",
        "Subject: Forwarded container",
        "Date: Thu, 31 Dec 2026 08:47:57 +0000",
        "MIME-Version: 1.0",
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        "Content-Type: text/plain; charset=utf-8",
        "",
        "",
        `--${boundary}`,
        'Content-Type: message/rfc822; name="inner.eml"',
        'Content-Disposition: attachment; filename="inner.eml"',
        "",
        innerEml,
        `--${boundary}--`,
        "",
      ].join("\r\n"),
    );

    const m = makeMockMessage({ from: envFrom, to, rawBytes: raw });
    await handleEmail(m.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
    expect(m.getRejected()).toBeNull();

    const stored = await readAllItems(doStub);
    expect(stored.items).toHaveLength(1);
    const meta = JSON.parse(stored.items[0].metadata_json!) as ItemMetadata;
    expect(meta.subject).toBe("Forwarded container");
    expect(meta.attachments).toHaveLength(1);
    expect(meta.attachments[0].content_type).toBe("message/rfc822");
  });

  it("rejects from_mismatch if postal-mime parsed From differs from verified From", async () => {
    const testEnv = makeTestEnv();
    const doStub = freshStub("proton-af-from-mismatch");
    const blobs = new MemoryBlobStore();
    const to = "inbox+jobs@example.com";
    const envFrom = "owner=example.com+inbox+jobs=example.com@forward.protonmail.ch";
    const raw = buildProtonAutoForwardRaw({
      envelopeFrom: envFrom,
      fromHeader: "real@vendor.example",
    });

    const origParse = PostalMime.parse.bind(PostalMime);
    const parseSpy = vi.spyOn(PostalMime, "parse").mockImplementation(async (input, options) => {
      const parsed = await origParse(input, options);
      parsed.from = { name: "Spoof", address: "spoof@evil.example" };
      return parsed;
    });
    const logged: Array<Record<string, unknown>> = [];
    const logSpy = vi.spyOn(console, "log").mockImplementation((line) => {
      try {
        logged.push(JSON.parse(String(line)));
      } catch {
        // ignore non-JSON
      }
    });
    try {
      const m = makeMockMessage({ from: envFrom, to, rawBytes: raw });
      await handleEmail(m.message, testEnv, makeCtx(), { blobStore: blobs, doStub });
      expect(m.getRejected()).toBe("Message rejected");
    } finally {
      parseSpy.mockRestore();
      logSpy.mockRestore();
    }

    expect((await readAllItems(doStub)).items).toHaveLength(0);
    expect(logged.at(-1)?.errorCode).toBe("from_mismatch");
  });
});
