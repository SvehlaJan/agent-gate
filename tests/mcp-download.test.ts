import { env, SELF } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleEmail } from "../src/email";
import type { GateDO } from "../src/gate-do";
import type { Env } from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();

const ALPHA_TOKEN = "test-token-alpha-0000000000000000";
const BETA_TOKEN = "test-token-beta-0000000000000000";

let seq = 0;

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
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

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function wrapBase64(b64: string): string {
  return b64.replace(/(.{76})/g, "$1\r\n");
}

interface AttachmentSpec {
  filename: string;
  contentType: string;
  bytes: Uint8Array;
  disposition?: "attachment" | "inline";
}

function buildMultipartEmail(opts: {
  to: string;
  from?: string;
  subject: string;
  date?: string;
  text: string;
  html?: string;
  messageId?: string;
  attachments?: AttachmentSpec[];
}): { raw: string; messageId: string } {
  const from = opts.from ?? "owner@example.com";
  const fromDomain = from.slice(from.lastIndexOf("@") + 1);
  const messageId = opts.messageId ?? `<mcp-test-${Date.now()}-${++seq}@example.com>`;
  const date = opts.date ?? "Tue, 01 Dec 2026 10:00:00 +0000";
  const boundary = `----boundary-${Date.now()}-${seq}`;

  const lines: string[] = [
    `ARC-Authentication-Results: i=1; mx.cloudflare.net; dmarc=pass header.from=${fromDomain}`,
    `Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=${fromDomain}`,
    `From: ${from}`,
    `To: ${opts.to}`,
    `Subject: ${opts.subject}`,
    `Date: ${date}`,
    `Message-ID: ${messageId}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset=utf-8`,
    `Content-Transfer-Encoding: 8bit`,
    ``,
    opts.text,
  ];

  if (opts.html) {
    lines.push(
      `--${boundary}`,
      `Content-Type: text/html; charset=utf-8`,
      `Content-Transfer-Encoding: 8bit`,
      ``,
      opts.html,
    );
  }

  for (const att of opts.attachments ?? []) {
    lines.push(
      `--${boundary}`,
      `Content-Type: ${att.contentType}; name="${att.filename}"`,
      `Content-Disposition: ${att.disposition ?? "attachment"}; filename="${att.filename}"`,
      `Content-Transfer-Encoding: base64`,
      ``,
      wrapBase64(encodeBase64(att.bytes)),
    );
  }

  lines.push(`--${boundary}--`, ``);
  return { raw: lines.join("\r\n"), messageId };
}

function makeRawEmailMessage(
  to: string,
  rawStr: string,
  from = "owner@example.com",
): { message: ForwardableEmailMessage; rejected: string[] } {
  const bytes = encoder.encode(rawStr);
  const rejected: string[] = [];
  const raw = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
  const message = {
    from,
    to,
    headers: new Headers(),
    raw,
    rawSize: bytes.byteLength,
    setReject(reason: string) {
      rejected.push(reason);
    },
    forward: async () => {},
    reply: async () => {},
  } as unknown as ForwardableEmailMessage;
  return { message, rejected };
}

async function ingestEmail(opts: {
  to: string;
  subject: string;
  text: string;
  html?: string;
  attachments?: AttachmentSpec[];
  date?: string;
}): Promise<void> {
  const { raw } = buildMultipartEmail(opts);
  const { message, rejected } = makeRawEmailMessage(opts.to, raw);
  await handleEmail(message, typedEnv, makeCtx());
  expect(rejected).toEqual([]);
}

async function mcpPost(
  body: unknown,
  opts: {
    token?: string | null;
    headers?: Record<string, string>;
    rawBody?: BodyInit | null;
  } = {},
): Promise<Response> {
  const headers = new Headers(opts.headers);
  if (opts.token !== null && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${opts.token ?? ALPHA_TOKEN}`);
  }
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return SELF.fetch("http://127.0.0.1:3000/mcp", {
    method: "POST",
    headers,
    body: opts.rawBody !== undefined ? opts.rawBody : JSON.stringify(body),
  });
}

async function callTool(
  name: string,
  args: Record<string, unknown> = {},
  token: string = ALPHA_TOKEN,
): Promise<{
  res: Response;
  rpc: {
    jsonrpc: string;
    id: number;
    result?: {
      content: Array<{ type: string; text: string }>;
      isError?: boolean;
    };
    error?: { code: number; message: string; data?: Record<string, unknown> };
  };
  payload: Record<string, unknown>;
}> {
  const res = await mcpPost(
    {
      jsonrpc: "2.0",
      id: ++seq,
      method: "tools/call",
      params: { name, arguments: args },
    },
    { token },
  );
  const rpc = (await res.json()) as {
    jsonrpc: string;
    id: number;
    result?: {
      content: Array<{ type: string; text: string }>;
      isError?: boolean;
    };
    error?: { code: number; message: string; data?: Record<string, unknown> };
  };
  const payload =
    rpc.result?.content?.[0]?.text
      ? (JSON.parse(rpc.result.content[0].text) as Record<string, unknown>)
      : {};
  return { res, rpc, payload };
}

function captureLogs(): { logs: Record<string, unknown>[]; restore: () => void } {
  const logs: Record<string, unknown>[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    const first = args[0];
    if (typeof first === "string") {
      try {
        logs.push(JSON.parse(first) as Record<string, unknown>);
      } catch {
        // ignore non-JSON logs
      }
    }
  });
  return { logs, restore: () => spy.mockRestore() };
}

afterEach(async () => {
  // Wipe any live downloadToken keepalive timers and restore Kill Switch to enabled.
  const stub = getGateStub();
  await stub.setAgentsEnabled(false);
  await stub.setAgentsEnabled(true);
});

describe("MCP transport, auth, and protocol", () => {
  it("rejects GET and DELETE /mcp with 405 and Allow: POST", async () => {
    for (const method of ["GET", "DELETE"]) {
      const res = await SELF.fetch("http://127.0.0.1:3000/mcp", { method });
      expect(res.status).toBe(405);
      expect(res.headers.get("Allow")).toBe("POST");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }
  });

  it("rejects missing and bad bearer tokens with 401 and traceId", async () => {
    const missingRes = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { token: null },
    );
    expect(missingRes.status).toBe(401);
    expect(missingRes.headers.get("Cache-Control")).toBe("no-store");
    expect(missingRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const missingJson = (await missingRes.json()) as { traceId?: string };
    expect(missingJson.traceId).toMatch(/^[0-9a-f]{8}$/);

    const badRes = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { token: "wrong-token-value" },
    );
    expect(badRes.status).toBe(401);
    const badJson = (await badRes.json()) as { traceId?: string };
    expect(badJson.traceId).toMatch(/^[0-9a-f]{8}$/);
  });

  it("rejects any Origin header with 403 and traceId", async () => {
    const res = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { headers: { Origin: "https://evil.example" } },
    );
    expect(res.status).toBe(403);
    const json = (await res.json()) as { traceId?: string };
    expect(json.traceId).toMatch(/^[0-9a-f]{8}$/);
  });

  it("rejects non-JSON Content-Type with 415 and accepts charset parameter", async () => {
    const badRes = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { headers: { "Content-Type": "text/plain" } },
    );
    expect(badRes.status).toBe(415);
    const badJson = (await badRes.json()) as { traceId?: string };
    expect(badJson.traceId).toMatch(/^[0-9a-f]{8}$/);

    const okRes = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { headers: { "Content-Type": "application/json; charset=UTF-8" } },
    );
    expect(okRes.status).toBe(200);
  });

  it("rejects chunked request body > 64 KB with 413 even without Content-Length", async () => {
    const chunk = new Uint8Array(16 * 1024).fill(0x61); // 'a'
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        // 5 chunks = 80 KB > 64 KB
        for (let i = 0; i < 5; i++) {
          controller.enqueue(chunk.slice());
        }
        controller.close();
      },
    });
    const req = new Request("http://127.0.0.1:3000/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ALPHA_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: stream,
    });
    expect(req.headers.get("Content-Length")).toBeNull();

    const res = await SELF.fetch(req);
    expect(res.status).toBe(413);
    const json = (await res.json()) as { traceId?: string };
    expect(json.traceId).toMatch(/^[0-9a-f]{8}$/);
  });

  it("returns 202 empty body for JSON-RPC notifications (no id)", async () => {
    const res = await mcpPost({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(res.status).toBe(202);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await res.text()).toBe("");
  });

  it("negotiates protocolVersion on initialize and includes untrusted-content instructions", async () => {
    for (const version of ["2025-03-26", "2025-06-18", "2025-11-25"]) {
      const res = await mcpPost(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: version,
            capabilities: {},
            clientInfo: { name: "test-client", version: "1.0.0" },
          },
        },
        { headers: { "MCP-Protocol-Version": version } },
      );
      expect(res.status).toBe(200);
      const rpc = (await res.json()) as {
        result: { protocolVersion: string; instructions: string; capabilities: { tools: object } };
      };
      expect(rpc.result.protocolVersion).toBe(version);
      expect(rpc.result.capabilities.tools).toBeDefined();
      expect(rpc.result.instructions.toLowerCase()).toContain("untrusted");
      expect(rpc.result.instructions).toContain("tags_list");
    }

    const fallbackRes = await mcpPost({
      jsonrpc: "2.0",
      id: 2,
      method: "initialize",
      params: { protocolVersion: "2099-01-01" },
    });
    expect(fallbackRes.status).toBe(200);
    const fallbackRpc = (await fallbackRes.json()) as {
      result: { protocolVersion: string };
    };
    expect(fallbackRpc.result.protocolVersion).toBe("2025-11-25");
  });

  it("handles ping and returns all 5 annotated tools on tools/list", async () => {
    const pingRes = await mcpPost({ jsonrpc: "2.0", id: 10, method: "ping" });
    expect(pingRes.status).toBe(200);
    const pingRpc = (await pingRes.json()) as { result: Record<string, unknown> };
    expect(pingRpc.result).toEqual({});

    const listRes = await mcpPost({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/list",
    });
    expect(listRes.status).toBe(200);
    const listRpc = (await listRes.json()) as {
      result: {
        tools: Array<{
          name: string;
          description: string;
          annotations: { readOnlyHint: boolean; openWorldHint?: boolean };
        }>;
      };
    };
    const names = listRpc.result.tools.map((t) => t.name);
    expect(names).toEqual([
      "tags_list",
      "inbox_list",
      "inbox_read",
      "vault_request",
      "vault_result",
    ]);

    const byName = new Map(listRpc.result.tools.map((t) => [t.name, t]));
    expect(byName.get("tags_list")?.annotations.readOnlyHint).toBe(true);
    expect(byName.get("inbox_list")?.annotations.readOnlyHint).toBe(true);
    expect(byName.get("inbox_read")?.annotations.readOnlyHint).toBe(true);
    expect(byName.get("vault_request")?.annotations.readOnlyHint).toBe(false);
    expect(byName.get("vault_request")?.annotations.openWorldHint).toBe(true);
    expect(byName.get("vault_result")?.annotations.readOnlyHint).toBe(true);
  });

  it("returns self-correcting tool errors with traceId for invalid params and Phase 1 vault tools", async () => {
    const badSince = await callTool("inbox_list", { since: "not-a-date" });
    expect(badSince.res.status).toBe(200);
    expect(badSince.rpc.result?.isError).toBe(true);
    expect(badSince.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(badSince.payload.hint ?? badSince.payload.error)).toMatch(/ISO/i);

    const rolloverDate = await callTool("inbox_list", { since: "2026-02-31T00:00:00Z" });
    expect(rolloverDate.rpc.result?.isError).toBe(true);
    expect(rolloverDate.payload.traceId).toMatch(/^[0-9a-f]{8}$/);

    const badLimit = await callTool("inbox_list", { limit: 101 });
    expect(badLimit.rpc.result?.isError).toBe(true);
    expect(badLimit.payload.traceId).toMatch(/^[0-9a-f]{8}$/);

    const badIds = await callTool("inbox_read", { ids: [] });
    expect(badIds.rpc.result?.isError).toBe(true);
    expect(badIds.payload.traceId).toMatch(/^[0-9a-f]{8}$/);

    const vaultReq = await callTool("vault_request", { reason: "need tax receipt" });
    expect(vaultReq.rpc.result?.isError).toBe(true);
    expect(vaultReq.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(vaultReq.payload.error)).toMatch(/phase 1|phase 2/i);

    const vaultRes = await callTool("vault_result", { request_id: "abc" });
    expect(vaultRes.rpc.result?.isError).toBe(true);
    expect(vaultRes.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(vaultRes.payload.error)).toMatch(/phase 1|phase 2/i);

    const unknown = await callTool("does_not_exist", {});
    expect(unknown.rpc.result?.isError).toBe(true);
    expect(unknown.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
  });

  it("authenticates second agent token without short-circuiting and enforces Kill Switch (403)", async () => {
    const betaPing = await mcpPost(
      { jsonrpc: "2.0", id: 20, method: "ping" },
      { token: BETA_TOKEN },
    );
    expect(betaPing.status).toBe(200);

    await getGateStub().setAgentsEnabled(false);

    const blocked = await mcpPost({ jsonrpc: "2.0", id: 21, method: "ping" });
    expect(blocked.status).toBe(403);
    const blockedJson = (await blocked.json()) as { traceId?: string };
    expect(blockedJson.traceId).toMatch(/^[0-9a-f]{8}$/);
  });
});

describe("Inbox tools, inline attachment budget, and single-use /d/:token", () => {
  it("ingests newsletter + attachments, filters inbox_list, enforces 512 KB inline budget & UTF-8 fallback, and serves single-use /d/:token", async () => {
    const capture = captureLogs();
    const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0xde, 0xad, 0xbe, 0xef]);
    const icsText = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nSUMMARY:Flight\r\nEND:VCALENDAR\r\n";
    const invalidUtf8Bytes = new Uint8Array([0x68, 0x69, 0x20, 0xff, 0xfe, 0x80]);

    const txtAttachments: AttachmentSpec[] = [];
    for (let i = 1; i <= 6; i++) {
      txtAttachments.push({
        filename: `chunk-${i}.txt`,
        contentType: "text/plain",
        bytes: new Uint8Array(100 * 1024).fill(0x41 + i - 1), // 100 KB of 'A'..'F'
      });
    }

    const beforeIngestIso = new Date(Date.now() - 10_000).toISOString();

    await ingestEmail({
      to: "inbox+travel@example.com",
      subject: "Flight confirmation PDF & schedule",
      text: "Here is your forwarded flight confirmation.\n\n---------- Forwarded message ---------\nFrom: Airline Bookings <bookings@airline.example>\nSubject: Flight",
      attachments: [
        { filename: "flight.ics", contentType: "text/calendar", bytes: encoder.encode(icsText) },
        { filename: "ticket.pdf", contentType: "application/pdf", bytes: pdfBytes },
        ...txtAttachments,
        { filename: "broken-utf8.txt", contentType: "text/plain", bytes: invalidUtf8Bytes },
      ],
    });

    await ingestEmail({
      to: "inbox+digest@example.com",
      subject: "Plain weekly digest",
      text: "Short text without attachments.",
    });

    const afterIngestIso = new Date(Date.now() + 10_000).toISOString();

    try {
      // 1. tags_list counts
      const tagsRes = await callTool("tags_list", {});
      expect(tagsRes.rpc.result?.isError).toBeUndefined();
      const inboxTags = (tagsRes.payload.inbox as { total: number; tags: Record<string, number> }).tags;
      expect(inboxTags.travel).toBeGreaterThanOrEqual(1);
      expect(inboxTags.digest).toBeGreaterThanOrEqual(1);

      // 2. inbox_list filters
      const travelList = await callTool("inbox_list", {
        tags: ["travel"],
        from: "bookings@airline.example",
        q: "ticket.pdf",
        has_attachments: true,
        since: beforeIngestIso,
        until: afterIngestIso,
        limit: 10,
      });
      expect(travelList.rpc.result?.isError).toBeUndefined();
      const travelItems = travelList.payload.items as Array<{ id: string; tags: string[] }>;
      expect(travelItems).toHaveLength(1);
      const travelId = travelItems[0].id;

      // Pagination via before cursor
      const page1 = await callTool("inbox_list", { limit: 1 });
      const page1Items = page1.payload.items as Array<{ id: string }>;
      expect(page1Items).toHaveLength(1);
      const nextBefore = page1.payload.next_before as string;
      expect(nextBefore).toBe(page1Items[0].id);

      const page2 = await callTool("inbox_list", { limit: 1, before: nextBefore });
      const page2Items = page2.payload.items as Array<{ id: string }>;
      expect(page2Items).toHaveLength(1);
      expect(page2Items[0].id).not.toBe(page1Items[0].id);

      // 3. inbox_read inline attachment decryption + 512 KB total cap + invalid UTF-8 fallback
      const readRes = await callTool("inbox_read", { ids: [travelId] });
      expect(readRes.rpc.result?.isError).toBeUndefined();
      const readItems = readRes.payload.items as Array<{
        id: string;
        inline_attachments: Array<{
          index: number;
          filename: string;
          content_type: string;
          size: number;
          text: string;
        }>;
        downloadable_attachments: Array<{
          index: number;
          filename: string;
          content_type: string;
          size: number;
          download_url: string;
          expires_in_seconds: number;
          single_use: true;
        }>;
      }>;
      expect(readItems).toHaveLength(1);
      const item = readItems[0];

      // Must NOT leak internal DO fields
      expect("inline_candidates" in item).toBe(false);
      expect(JSON.stringify(item)).not.toContain("blob_key");

      // Inline: flight.ics + chunk-1..chunk-5 (500 KB + 62 bytes <= 512 KB)
      const inlineNames = item.inline_attachments.map((a) => a.filename);
      expect(inlineNames).toEqual([
        "flight.ics",
        "chunk-1.txt",
        "chunk-2.txt",
        "chunk-3.txt",
        "chunk-4.txt",
        "chunk-5.txt",
      ]);
      expect(item.inline_attachments[0].text.replace(/\r\n/g, "\n")).toBe(
        icsText.replace(/\r\n/g, "\n"),
      );
      expect(item.inline_attachments[1].text.length).toBe(100 * 1024);

      // Downloadable: ticket.pdf + chunk-6.txt (overflow) + broken-utf8.txt (fatal UTF-8 failure)
      const downloadNames = item.downloadable_attachments.map((a) => a.filename).sort();
      expect(downloadNames).toEqual([
        "broken-utf8.txt",
        "chunk-6.txt",
        "ticket.pdf",
      ]);

      const pdfDownload = item.downloadable_attachments.find(
        (a) => a.filename === "ticket.pdf",
      )!;
      expect(pdfDownload.single_use).toBe(true);
      expect(pdfDownload.expires_in_seconds).toBe(180);
      expect(pdfDownload.download_url).toMatch(/^http:\/\/127\.0\.0\.1:3000\/d\/[A-Za-z0-9_-]{32,128}$/);

      // 4. HEAD /d/:token -> 405 and does NOT burn token
      const headRes = await SELF.fetch(pdfDownload.download_url, { method: "HEAD" });
      expect(headRes.status).toBe(405);
      expect(headRes.headers.get("Allow")).toBe("GET");
      expect(headRes.headers.get("Cache-Control")).toBe("no-store");
      expect(headRes.headers.get("X-Content-Type-Options")).toBe("nosniff");

      // 5. First GET /d/:token -> 200 with exact decrypted PDF bytes & security headers
      const get1 = await SELF.fetch(pdfDownload.download_url, { method: "GET" });
      expect(get1.status).toBe(200);
      expect(get1.headers.get("Content-Type")).toBe("application/pdf");
      expect(get1.headers.get("Cache-Control")).toBe("no-store");
      expect(get1.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(get1.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
      expect(get1.headers.get("Content-Disposition")).toBe('attachment; filename="ticket.pdf"');
      const downloadedBytes = new Uint8Array(await get1.arrayBuffer());
      expect(downloadedBytes).toEqual(pdfBytes);

      // 6. Second GET /d/:token -> 404 (single-use burned)
      const get2 = await SELF.fetch(pdfDownload.download_url, { method: "GET" });
      expect(get2.status).toBe(404);

      // 7. Download chunk-6.txt and broken-utf8.txt cleanly
      const chunk6 = item.downloadable_attachments.find((a) => a.filename === "chunk-6.txt")!;
      const chunk6Res = await SELF.fetch(chunk6.download_url, { method: "GET" });
      expect(chunk6Res.status).toBe(200);
      const chunk6Bytes = new Uint8Array(await chunk6Res.arrayBuffer());
      expect(chunk6Bytes.byteLength).toBe(100 * 1024);
      expect(chunk6Bytes[0]).toBe(0x46); // 'F'

      const broken = item.downloadable_attachments.find((a) => a.filename === "broken-utf8.txt")!;
      const brokenRes = await SELF.fetch(broken.download_url, { method: "GET" });
      expect(brokenRes.status).toBe(200);
      expect(new Uint8Array(await brokenRes.arrayBuffer())).toEqual(invalidUtf8Bytes);

      // Verify allowlist logging: no tokens, no filenames, no subjects, no emails
      const serializedLogs = JSON.stringify(capture.logs);
      const pdfToken = pdfDownload.download_url.split("/d/")[1];
      expect(serializedLogs).not.toContain(pdfToken);
      expect(serializedLogs).not.toContain("ticket.pdf");
      expect(serializedLogs).not.toContain("Flight confirmation");
      expect(serializedLogs).not.toContain("bookings@airline.example");
      expect(serializedLogs).not.toContain(ALPHA_TOKEN);
      expect(capture.logs.some((l) => l.event === "mcp.call" && l.toolName === "inbox_read")).toBe(true);
      expect(capture.logs.some((l) => l.event === "attachment.download" && l.status === 200)).toBe(true);
    } finally {
      capture.restore();
    }
  });

  it("sanitizes hostile filename and content-type on /d/:token and enforces Kill Switch (403)", async () => {
    const svgBytes = encoder.encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
    await ingestEmail({
      to: "inbox+security@example.com",
      subject: "SVG security check",
      text: "Testing download sanitization.",
      attachments: [
        { filename: "clean.svg", contentType: "image/svg+xml", bytes: svgBytes },
      ],
    });

    const listRes = await callTool("inbox_list", { tags: ["security"], limit: 1 });
    const itemId = (listRes.payload.items as Array<{ id: string }>)[0].id;

    // Fetch raw blob_key + iv via GateDO inboxRead so we can mint a token with hostile filename/contentType
    const stub = getGateStub();
    const doRead = await stub.inboxRead({ agentId: "agent-alpha", ids: [itemId] });
    const downloadable = doRead.items[0].downloadable_attachments;
    // Consume the auto-minted token first to avoid lingering keepalive timers
    await SELF.fetch(downloadable[0].download_url, { method: "GET" });

    // Re-read blob metadata directly from the DO by checking a non-inline attachment:
    // Actually we can get blobKey & iv cleanly by inspecting the sealed body in R2 test?
    // Even simpler: store ciphertext directly in R2 with a known key and mint a hostile token!
    const { buildAad, importAesKey, sealBytes, toBase64Url } = await import("../src/crypto");
    const keyBytes = new Uint8Array(32); // matches vitest.config.ts INBOX_KEY
    const aesKey = await importAesKey(keyBytes, ["encrypt"]);
    const fakeItemId = `hostile-item-${++seq}`;
    const blobKey = `inbox/${fakeItemId}/0`;
    const aad = buildAad({ alg: "A256GCM", id: fakeItemId, collection: "inbox", part: "att:0" });
    const { iv, ciphertext } = await sealBytes(aesKey, svgBytes, aad);
    await typedEnv.BLOBS.put(blobKey, ciphertext);

    const minted = await stub.mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey,
      itemKey: null,
      iv: toBase64Url(iv),
      itemId: fakeItemId,
      attIndex: 0,
      filename: '../../evil"\r\nX-Injected: 1.svg',
      contentType: "image/svg+xml\r\nX-Evil: 1",
      size: svgBytes.byteLength,
    });

    const res = await SELF.fetch(minted.download_url, { method: "GET" });
    expect(res.status).toBe(200);
    expect(res.headers.get("X-Injected")).toBeNull();
    expect(res.headers.get("X-Evil")).toBeNull();
    expect(res.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(res.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const disp = res.headers.get("Content-Disposition") ?? "";
    expect(disp).toMatch(/^attachment; filename="[^"\r\n;\\]+"$/);
    expect(disp).not.toContain("..");
    expect(disp).not.toContain("/");
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(svgBytes);

    // Kill Switch off on /d/:token -> 403
    const minted2 = await stub.mintDownloadToken({
      agentId: "agent-alpha",
      collection: "inbox",
      blobKey,
      itemKey: null,
      iv: toBase64Url(iv),
      itemId: fakeItemId,
      attIndex: 0,
      filename: "ok.svg",
      contentType: "image/svg+xml",
      size: svgBytes.byteLength,
    });
    await stub.setAgentsEnabled(false);
    const blockedRes = await SELF.fetch(minted2.download_url, { method: "GET" });
    expect(blockedRes.status).toBe(403);
    const blockedJson = (await blockedRes.json()) as { traceId?: string };
    expect(blockedJson.traceId).toMatch(/^[0-9a-f]{8}$/);

    // Invalid token format -> 404
    const badTokRes = await SELF.fetch("http://127.0.0.1:3000/d/too-short", { method: "GET" });
    expect(badTokRes.status).toBe(404);
  });

  it("returns 404 JSON with no-store and nosniff on unknown routes", async () => {
    const res = await SELF.fetch("http://127.0.0.1:3000/unknown");
    expect(res.status).toBe(404);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
  });
});

describe("Fix Round 1 review regressions", () => {
  it("never logs or echoes attacker-supplied unknown tool names", async () => {
    const marker = "SECRET_EXFIL_MARKER_123";
    const capture = captureLogs();
    try {
      const { rpc, payload } = await callTool(marker, {});
      expect(rpc.result?.isError).toBe(true);
      expect(payload.traceId).toMatch(/^[0-9a-f]{8}$/);
      expect(String(payload.error)).not.toContain(marker);
      expect(JSON.stringify(capture.logs)).not.toContain(marker);
      const logLine = capture.logs.find((l) => l.traceId === payload.traceId);
      expect(logLine).toBeDefined();
      expect(logLine?.event).toBe("mcp.call");
      expect(logLine?.outcome).toBe("reject");
      expect(logLine?.errorCode).toBe("unknown_tool");
      expect(logLine?.toolName).toBe("unknown");
    } finally {
      capture.restore();
    }
  });

  it("treats date-only until (YYYY-MM-DD) as inclusive end-of-day UTC", async () => {
    const stub = getGateStub();
    const { importAesKey, sealInboxBody } = await import("../src/crypto");
    const aesKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
    const id = `01900000-0000-7000-8000-${String(++seq).padStart(12, "0")}`;
    const midDayMs = Date.parse("2026-06-15T12:34:56.789Z");
    const sealed = await sealInboxBody(
      aesKey,
      id,
      JSON.stringify({
        headers: {
          from: "owner@example.com",
          to: "inbox+dates@example.com",
          subject: "Mid-day UTC check",
          date: "2026-06-15T12:34:56.789Z",
          message_id: `<date-${seq}@example.com>`,
        },
        forwarded_from: null,
        text: "Mid-day body.",
        html: null,
        attachments: [],
      }),
    );

    const put = await stub.putItem({
      id,
      collection: "inbox",
      tags: ["datecheck"],
      metadata: {
        from: "owner@example.com",
        forwarded_from: null,
        subject: "Mid-day UTC check",
        date: "2026-06-15T12:34:56.789Z",
        attachments: [],
      },
      summary: null,
      messageIdHmac: `hmac-datecheck-${seq}`,
      attachmentCount: 0,
      createdAt: midDayMs,
      body: sealed,
    });
    expect(put.ok).toBe(true);

    const sameDay = await callTool("inbox_list", {
      tags: ["datecheck"],
      since: "2026-06-15",
      until: "2026-06-15",
    });
    expect(sameDay.rpc.result?.isError).toBeUndefined();
    const items = sameDay.payload.items as Array<{ id: string }>;
    expect(items.map((i) => i.id)).toEqual([id]);

    const prevDay = await callTool("inbox_list", {
      tags: ["datecheck"],
      since: "2026-06-14",
      until: "2026-06-14",
    });
    expect(prevDay.rpc.result?.isError).toBeUndefined();
    expect(prevDay.payload.items).toEqual([]);
  });

  it("emits allowlisted mcp.call reject logs for invalid request id, missing tool name, and non-object arguments", async () => {
    const capture = captureLogs();
    try {
      // 1. Invalid Request id
      const badIdRes = await mcpPost({
        jsonrpc: "2.0",
        id: { nested: true },
        method: "ping",
      });
      expect(badIdRes.status).toBe(400);
      const badIdRpc = (await badIdRes.json()) as {
        error: { data: { traceId: string } };
      };
      const badIdLog = capture.logs.find(
        (l) => l.traceId === badIdRpc.error.data.traceId,
      );
      expect(badIdLog).toBeDefined();
      expect(badIdLog?.event).toBe("mcp.call");
      expect(badIdLog?.outcome).toBe("reject");
      expect(badIdLog?.errorCode).toBe("invalid_request");
      expect(badIdLog?.status).toBe(400);
      expect(badIdLog?.agentId).toBe("agent-alpha");
      expect(badIdLog?.toolName).toBeUndefined();

      // 2. Missing tool name
      const missingNameRes = await mcpPost({
        jsonrpc: "2.0",
        id: ++seq,
        method: "tools/call",
        params: {},
      });
      expect(missingNameRes.status).toBe(200);
      const missingNameRpc = (await missingNameRes.json()) as {
        error: { data: { traceId: string } };
      };
      const missingNameLog = capture.logs.find(
        (l) => l.traceId === missingNameRpc.error.data.traceId,
      );
      expect(missingNameLog).toBeDefined();
      expect(missingNameLog?.event).toBe("mcp.call");
      expect(missingNameLog?.outcome).toBe("reject");
      expect(missingNameLog?.errorCode).toBe("invalid_params");
      expect(missingNameLog?.status).toBe(200);
      expect(missingNameLog?.agentId).toBe("agent-alpha");
      expect(missingNameLog?.toolName).toBeUndefined();

      // 3. Non-object tool arguments (with attacker-controlled name)
      const nonObjRes = await mcpPost({
        jsonrpc: "2.0",
        id: ++seq,
        method: "tools/call",
        params: { name: "UNVALIDATED_TOOL_SECRET", arguments: "not-an-object" },
      });
      expect(nonObjRes.status).toBe(200);
      const nonObjRpc = (await nonObjRes.json()) as {
        result: { isError: boolean; content: Array<{ text: string }> };
      };
      expect(nonObjRpc.result.isError).toBe(true);
      const nonObjPayload = JSON.parse(nonObjRpc.result.content[0].text) as {
        traceId: string;
      };
      const nonObjLog = capture.logs.find(
        (l) => l.traceId === nonObjPayload.traceId,
      );
      expect(nonObjLog).toBeDefined();
      expect(nonObjLog?.event).toBe("mcp.call");
      expect(nonObjLog?.outcome).toBe("reject");
      expect(nonObjLog?.errorCode).toBe("invalid_params");
      expect(nonObjLog?.status).toBe(200);
      expect(nonObjLog?.agentId).toBe("agent-alpha");
      expect(nonObjLog?.toolName).toBeUndefined();
      expect(JSON.stringify(capture.logs)).not.toContain("UNVALIDATED_TOOL_SECRET");
    } finally {
      capture.restore();
    }
  });

  it("rejects unrecognized tool arguments despite additionalProperties: false", async () => {
    const extraTags = await callTool("tags_list", { extra: 1 });
    expect(extraTags.rpc.result?.isError).toBe(true);
    expect(extraTags.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(extraTags.payload.error)).toMatch(/unknown|unexpected|unrecognized/i);

    const extraList = await callTool("inbox_list", { tag: "travel" });
    expect(extraList.rpc.result?.isError).toBe(true);
    expect(extraList.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(extraList.payload.hint)).toContain("tags");
    expect(String(extraList.payload.hint)).toContain("limit");

    const extraRead = await callTool("inbox_read", {
      ids: ["abc"],
      includeHtml: true,
    });
    expect(extraRead.rpc.result?.isError).toBe(true);
    expect(extraRead.payload.traceId).toMatch(/^[0-9a-f]{8}$/);
    expect(String(extraRead.payload.hint)).toContain("include_html");
  });
});

describe("Final fix wave regressions", () => {
  it("logs attachment.download reject telemetry with blob_get_failed and decrypt_failed in handleDownload", async () => {
    const stub = getGateStub();
    const capture = captureLogs();
    try {
      // 1. Simulate R2 blobStore.get failure
      const missingKey = `inbox/missing-r2-${++seq}/0`;
      const mintedBlobFail = await stub.mintDownloadToken({
        agentId: "agent-alpha",
        collection: "inbox",
        blobKey: missingKey,
        itemKey: null,
        iv: "AAAAAAAAAAAAAAAA",
        itemId: `item-blob-fail-${seq}`,
        attIndex: 0,
        filename: "report.pdf",
        contentType: "application/pdf",
        size: 100,
      });

      const getSpy = vi
        .spyOn(typedEnv.BLOBS, "get")
        .mockRejectedValueOnce(new Error("Simulated R2 read error"));
      const blobFailRes = await SELF.fetch(mintedBlobFail.download_url, {
        method: "GET",
      });
      getSpy.mockRestore();

      expect(blobFailRes.status).toBe(500);
      const blobFailJson = (await blobFailRes.json()) as { traceId: string };
      const blobFailLog = capture.logs.find(
        (l) => l.traceId === blobFailJson.traceId,
      );
      expect(blobFailLog).toBeDefined();
      expect(blobFailLog?.event).toBe("attachment.download");
      expect(blobFailLog?.outcome).toBe("reject");
      expect(blobFailLog?.errorCode).toBe("blob_get_failed");
      expect(blobFailLog?.agentId).toBe("agent-alpha");
      expect(blobFailLog?.collection).toBe("inbox");
      expect(blobFailLog?.status).toBe(500);
      expect(typeof blobFailLog?.blobMs).toBe("number");
      expect(typeof blobFailLog?.durationMs).toBe("number");

      // 2. Simulate AES-GCM decrypt failure (corrupted ciphertext)
      const corruptItemId = `item-decrypt-fail-${++seq}`;
      const corruptKey = `inbox/${corruptItemId}/0`;
      await typedEnv.BLOBS.put(corruptKey, new Uint8Array([1, 2, 3, 4, 5]));
      const mintedDecryptFail = await stub.mintDownloadToken({
        agentId: "agent-alpha",
        collection: "inbox",
        blobKey: corruptKey,
        itemKey: null,
        iv: "AAAAAAAAAAAAAAAA",
        itemId: corruptItemId,
        attIndex: 0,
        filename: "corrupt.pdf",
        contentType: "application/pdf",
        size: 5,
      });

      const decryptFailRes = await SELF.fetch(mintedDecryptFail.download_url, {
        method: "GET",
      });
      await typedEnv.BLOBS.delete(corruptKey);

      expect(decryptFailRes.status).toBe(500);
      const decryptFailJson = (await decryptFailRes.json()) as { traceId: string };
      const decryptFailLog = capture.logs.find(
        (l) => l.traceId === decryptFailJson.traceId,
      );
      expect(decryptFailLog).toBeDefined();
      expect(decryptFailLog?.event).toBe("attachment.download");
      expect(decryptFailLog?.outcome).toBe("reject");
      expect(decryptFailLog?.errorCode).toBe("decrypt_failed");
      expect(decryptFailLog?.agentId).toBe("agent-alpha");
      expect(decryptFailLog?.itemId).toBe(corruptItemId);
      expect(decryptFailLog?.collection).toBe("inbox");
      expect(decryptFailLog?.status).toBe(500);
      expect(typeof decryptFailLog?.blobMs).toBe("number");
      expect(typeof decryptFailLog?.durationMs).toBe("number");
    } finally {
      capture.restore();
    }
  });

  it("does not mint doomed /d/:token URLs in inbox_read when inline candidate R2 blob is missing", async () => {
    const stub = getGateStub();
    const { importAesKey, sealInboxBody } = await import("../src/crypto");
    const aesKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
    const id = `01900000-0000-7000-8001-${String(++seq).padStart(12, "0")}`;
    const missingBlobKey = `inbox/${id}/0`;
    const sealed = await sealInboxBody(
      aesKey,
      id,
      JSON.stringify({
        headers: {
          from: "owner@example.com",
          to: "inbox+missingblob@example.com",
          subject: "Missing inline blob",
          date: "2026-06-15T12:00:00.000Z",
          message_id: `<missing-blob-${seq}@example.com>`,
        },
        forwarded_from: null,
        text: "Attachment blob was deleted from R2.",
        html: null,
        attachments: [
          {
            index: 0,
            filename: "gone.ics",
            content_type: "text/calendar",
            size: 128,
            blob_key: missingBlobKey,
            iv: "AAAAAAAAAAAAAAAA",
          },
        ],
      }),
    );

    const put = await stub.putItem({
      id,
      collection: "inbox",
      tags: ["missingblob"],
      metadata: {
        from: "owner@example.com",
        forwarded_from: null,
        subject: "Missing inline blob",
        date: "2026-06-15T12:00:00.000Z",
        attachments: [
          {
            index: 0,
            filename: "gone.ics",
            content_type: "text/calendar",
            size: 128,
          },
        ],
      },
      summary: null,
      messageIdHmac: `hmac-missing-blob-${seq}`,
      attachmentCount: 1,
      createdAt: Date.now(),
      body: sealed,
    });
    expect(put.ok).toBe(true);

    const readRes = await callTool("inbox_read", { ids: [id] });
    expect(readRes.rpc.result?.isError).toBeUndefined();
    const items = readRes.payload.items as Array<{
      inline_attachments: unknown[];
      downloadable_attachments: unknown[];
    }>;
    expect(items).toHaveLength(1);
    expect(items[0].inline_attachments).toEqual([]);
    expect(items[0].downloadable_attachments).toEqual([]);
  });
});
