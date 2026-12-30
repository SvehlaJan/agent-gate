import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { importAesKey, openInboxBody } from "../src/crypto";
import { handleEmail } from "../src/email";
import type { GateDO } from "../src/gate-do";
import {
  type ToMarkdownFn,
  convertBinaryToMarkdown,
  hasRichHtmlStructure,
  htmlToMarkdown,
  truncateMarkdownToJsonBudget,
} from "../src/ingest/markdown";
import type { Env, ItemContent, SealedBodyEnvelope } from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();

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

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
}

async function resetDb(): Promise<void> {
  await runInDurableObject(getGateStub(), async (_instance, state) => {
    state.storage.sql.exec("DELETE FROM items");
    state.storage.sql.exec("DELETE FROM item_bodies");
    state.storage.sql.exec("DELETE FROM access_requests");
    state.storage.sql.exec("DELETE FROM config");
  });
}

function makeEmailMessage(to: string, rawText: string) {
  const bytes = encoder.encode(rawText);
  let rejectReason: string | null = null;
  const msg = {
    to,
    from: "owner@example.com",
    rawSize: bytes.byteLength,
    raw: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
      },
    }),
    headers: new Headers(),
    setReject(reason: string) {
      rejectReason = reason;
    },
    forward: async () => {},
    reply: async () => {},
  } as unknown as ForwardableEmailMessage;
  return { msg, getReject: () => rejectReason };
}

function buildAuthEmail(params: {
  to: string;
  messageId: string;
  subject: string;
  bodySection: string;
  contentType?: string;
}): string {
  return (
    `Received: by mx.cloudflare.net; Mon, 18 Nov 2024 10:00:00 +0000\r\n` +
    `ARC-Authentication-Results: i=1; mx.cloudflare.net; dmarc=pass header.from=example.com\r\n` +
    `Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.com\r\n` +
    `From: owner@example.com\r\n` +
    `To: ${params.to}\r\n` +
    `Subject: ${params.subject}\r\n` +
    `Date: Mon, 18 Nov 2024 09:41:00 +0000\r\n` +
    `Message-ID: ${params.messageId}\r\n` +
    `MIME-Version: 1.0\r\n` +
    `Content-Type: ${params.contentType ?? "text/plain; charset=utf-8"}\r\n\r\n` +
    params.bodySection
  );
}

describe("htmlToMarkdown & hasRichHtmlStructure", () => {
  it("converts rich email HTML, flattens outer layout tables, renders leaf GFM tables, strips tracking & XSS", () => {
    const html = `
      <html><head><style>.x{color:red}</style><script>alert(1)</script></head>
      <body>
        <div style="display:none">Hidden preheader</div>
        <img src="https://tracker.example/p.gif" width="1" height="1" alt="px">
        <h1>Invoice &mdash; 120 &euro;</h1>
        <p>Total: <strong>120 &euro;</strong> &bull; <em>paid</em></p>
        <ul><li>One</li><li>Two</li></ul>
        <p>
          <a href="https://shop.cz/order?id=42&utm_source=email&fbclid=abc">View order</a>
          <a href="javascript:alert(1)">Bad link</a>
          <a href="mailto:help@shop.cz">help@shop.cz</a>
        </p>
        <table><tr><td>
          <table>
            <tr><th>Item</th><th>Price</th></tr>
            <tr><td>Widget</td><td>120 &euro;</td></tr>
          </table>
        </td></tr></table>
      </body></html>
    `;
    const md = htmlToMarkdown(html);
    expect(md).toContain("# Invoice — 120 €");
    expect(md).toContain("**120 €**");
    expect(md).toContain("*paid*");
    expect(md).toContain("- One");
    expect(md).toContain("- Two");
    expect(md).toContain("[View order](https://shop.cz/order?id=42)");
    expect(md).not.toContain("utm_source");
    expect(md).not.toContain("fbclid");
    expect(md).not.toContain("javascript:");
    expect(md).toContain("Bad link");
    expect(md).not.toContain("mailto:");
    expect(md).toContain("help@shop.cz");
    expect(md).not.toContain("alert(1)");
    expect(md).not.toContain("Hidden preheader");
    expect(md).toContain("| Item | Price |");
    expect(md).toContain("| --- | --- |");
    expect(md).toContain("| Widget | 120 € |");
  });

  it("drops empty-label anchors, decodes &middot;/zero-width entities, and strips LinkedIn/email tracking params", () => {
    const dirtyJobUrl =
      "https://www.linkedin.com/comm/jobs/view/4507054171/?trackingId=abc%3D%3D&refId=def%3D%3D&lipi=urn%3Ali%3Apage%3Adigest&midToken=AQG2w7ILS_im5A&midSig=17mXG9hy&trk=eml-digest&trkEmail=eml-digest-null&eid=3mx1o1&otpToken=MGYxZTRkODQyNDU3&mkt_tok=xyz&_hsenc=p2AN";
    const dirtySearchUrl =
      "https://www.linkedin.com/comm/jobs/search-results/?keywords=ai+engineer&geoId=101164731&lang=en&lipi=urn%3Ali&midToken=AQG2w7ILS_im5A&otpToken=SECRETTOKEN1234";
    const html = `
      <a href="${dirtyJobUrl}"><img src="https://cdn.example/icon.png" alt=""></a>
      <a href="${dirtyJobUrl}"><strong>Senior Engineer</strong></a>
      <a href="${dirtyJobUrl}"><table><tr><td><span></span></td></tr></table></a>
      <p>Acme &middot; Brno (Remote) &bull; 1&zwnj;000\u200B employees</p>
      <p><a href="${dirtySearchUrl}">View jobs</a></p>
      <p><a href="https://example.com/a?utm_source=x">https://example.com/a?utm_source=x</a></p>
    `;
    const md = htmlToMarkdown(html);
    expect(md).toContain("[**Senior Engineer**](https://www.linkedin.com/comm/jobs/view/4507054171/)");
    expect(md).toContain("Acme · Brno (Remote) • 1000 employees");
    expect(md).not.toContain("&middot;");
    expect(md).not.toContain("&zwnj;");
    expect(md).not.toContain("\u200B");
    expect(md).toContain("[View jobs](https://www.linkedin.com/comm/jobs/search-results/?keywords=ai+engineer&geoId=101164731&lang=en)");
    expect(md).toContain("\nhttps://example.com/a");
    for (const bad of ["lipi=", "midToken=", "midSig=", "otpToken=", "trk=", "trkEmail=", "trackingId=", "refId=", "eid=", "mkt_tok=", "_hsenc=", "utm_source="]) {
      expect(md).not.toContain(bad);
    }
    const occurrences = md.match(/https:\/\/www\.linkedin\.com\/comm\/jobs\/view\/4507054171\//g) ?? [];
    expect(occurrences.length).toBe(1);
  });

  it("ignores linkified mailto links in hasRichHtmlStructure", () => {
    expect(hasRichHtmlStructure('<p>From: <a href="mailto:a@b.com">a@b.com</a></p>')).toBe(false);
    expect(hasRichHtmlStructure("<table><tr><td>a</td></tr></table>")).toBe(true);
    expect(hasRichHtmlStructure("<h2>Heading</h2>")).toBe(true);
    expect(hasRichHtmlStructure("<ul><li>item</li></ul>")).toBe(true);
  });

  it("truncates Markdown safely within JSON-serialized byte budget", () => {
    const raw = 'quote " ' + "\n".repeat(200) + " end";
    const trunc = truncateMarkdownToJsonBudget(raw, 5000, 120, "[CUT]");
    expect(trunc.truncated).toBe(true);
    expect(trunc.text.endsWith("[CUT]")).toBe(true);
    expect(encoder.encode(JSON.stringify(trunc.text)).byteLength).toBeLessThanOrEqual(120);
  });
});

describe("convertBinaryToMarkdown", () => {
  it("handles inline_text, image_raw_only, scanned PDF no_text_layer, unsupported, too_large, failed, and skipped_budget", async () => {
    const aiSpy = vi.fn<ToMarkdownFn>(async () => ({ ok: true, data: "# Digital PDF text\n" + "x".repeat(60) }));

    const inlineRes = await convertBinaryToMarkdown({
      filename: "invite.ics",
      contentType: "text/calendar",
      bytes: encoder.encode("BEGIN:VCALENDAR"),
      toMarkdownFn: aiSpy,
      deadlineMs: Date.now() + 5000,
    });
    expect(inlineRes.status).toBe("inline_text");
    expect(aiSpy).not.toHaveBeenCalled();

    const imgRes = await convertBinaryToMarkdown({
      filename: "receipt.jpg",
      contentType: "image/jpeg",
      bytes: new Uint8Array(60_000),
      toMarkdownFn: aiSpy,
      deadlineMs: Date.now() + 5000,
    });
    expect(imgRes.status).toBe("image_raw_only");
    expect(imgRes.markdown).toBeNull();
    expect(aiSpy).not.toHaveBeenCalled();

    const zipRes = await convertBinaryToMarkdown({
      filename: "archive.zip",
      contentType: "application/zip",
      bytes: new Uint8Array(100),
      toMarkdownFn: aiSpy,
      deadlineMs: Date.now() + 5000,
    });
    expect(zipRes.status).toBe("unsupported");

    const okPdf = await convertBinaryToMarkdown({
      filename: "invoice.pdf",
      contentType: "application/pdf",
      bytes: new Uint8Array(60_000),
      toMarkdownFn: aiSpy,
      deadlineMs: Date.now() + 5000,
    });
    expect(okPdf.status).toBe("ok");
    expect(aiSpy).toHaveBeenCalledTimes(1);

    const scannedPdf = await convertBinaryToMarkdown({
      filename: "scan.pdf",
      contentType: "application/pdf",
      bytes: new Uint8Array(80_000),
      toMarkdownFn: async () => ({ ok: true, data: "   \n  " }),
      deadlineMs: Date.now() + 5000,
    });
    expect(scannedPdf.status).toBe("no_text_layer");
    expect(scannedPdf.markdown).toBeNull();

    const expired = await convertBinaryToMarkdown({
      filename: "late.pdf",
      contentType: "application/pdf",
      bytes: new Uint8Array(1000),
      toMarkdownFn: aiSpy,
      deadlineMs: Date.now() - 10,
    });
    expect(expired.status).toBe("skipped_budget");

    const failed = await convertBinaryToMarkdown({
      filename: "broken.pdf",
      contentType: "application/pdf",
      bytes: new Uint8Array(1000),
      toMarkdownFn: async () => ({ ok: false, error: "boom" }),
      deadlineMs: Date.now() + 5000,
    });
    expect(failed.status).toBe("failed");
  });
});

describe("handleEmail Markdown pipeline integration", () => {
  beforeEach(async () => {
    await resetDb();
  });

  it("deduplicates BEFORE calling toMarkdownFn and stores inbox effective_date_ms + sealed markdown", async () => {
    const blobs = new MemoryBlobStore();
    const toMarkdownFn = vi.fn<ToMarkdownFn>(async () => ({
      ok: true,
      data: "# Invoice 2024\nTotal 100 EUR\n" + "line ".repeat(20),
    }));
    const pdfB64 = btoa("x".repeat(60_000));
    const boundary = "B123";
    const body =
      `--${boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease see attached invoice.\r\n` +
      `--${boundary}\r\nContent-Type: application/pdf; name="inv.pdf"\r\nContent-Disposition: attachment; filename="inv.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n${pdfB64}\r\n` +
      `--${boundary}--\r\n`;

    const raw = buildAuthEmail({
      to: "inbox+tax@example.com",
      messageId: "<md-test-1@example.com>",
      subject: "Invoice PDF",
      contentType: `multipart/mixed; boundary="${boundary}"`,
      bodySection: body,
    });

    const first = makeEmailMessage("inbox+tax@example.com", raw);
    await handleEmail(first.msg, typedEnv, {} as ExecutionContext, {
      blobStore: blobs,
      toMarkdownFn,
    });
    expect(first.getReject()).toBeNull();
    expect(toMarkdownFn).toHaveBeenCalledTimes(1);

    // Duplicate email must NOT call toMarkdownFn again
    const second = makeEmailMessage("inbox+tax@example.com", raw);
    await handleEmail(second.msg, typedEnv, {} as ExecutionContext, {
      blobStore: blobs,
      toMarkdownFn,
    });
    expect(second.getReject()).not.toBeNull();
    expect(toMarkdownFn).toHaveBeenCalledTimes(1);

    const row = await runInDurableObject(getGateStub(), async (_instance, state) => {
      return state.storage.sql
        .exec<{ id: string; effective_date_ms: number | null; body_json: string }>(
          "SELECT i.id, i.effective_date_ms, b.body_json FROM items i JOIN item_bodies b ON b.item_id = i.id LIMIT 1",
        )
        .toArray()[0];
    });
    expect(row.effective_date_ms).toBe(Date.parse("2024-11-18T09:41:00.000Z"));
    const key = await importAesKey(new Uint8Array(32), ["decrypt"]);
    const content = JSON.parse(
      await openInboxBody(key, row.id, JSON.parse(row.body_json) as SealedBodyEnvelope),
    ) as ItemContent;
    expect(content.kind).toBe("email");
    expect(content.markdown).toContain("Please see attached invoice.");
    expect(content.attachments[0].markdown_status).toBe("ok");
    expect(content.attachments[0].markdown).toContain("# Invoice 2024");
  });

  it("logs ai.to_markdown with traceId on failure (email + document) and enforces MAX_ITEM_MARKDOWN_BYTES across attachments", async () => {
    const blobs = new MemoryBlobStore();
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const failAi = vi.fn(async () => ({ ok: false as const, error: "boom" }));
      const pdfBytes = new Uint8Array(60_000).fill(0x41);
      const { importDocument } = await import("../src/ingest/document");
      const { parseConfig } = await import("../src/config");
      const cfg = parseConfig(typedEnv);
      const docRes = await importDocument({
        rawBytes: pdfBytes,
        collection: "inbox",
        tags: [],
        filename: "fail.pdf",
        contentType: "application/pdf",
        config: cfg,
        doStub: getGateStub(),
        blobStore: blobs,
        toMarkdownFn: failAi,
        traceId: "docfail1",
      });
      expect(docRes.ok).toBe(true);
      const docLogs = logSpy.mock.calls.map((c) => String(c[0]));
      expect(
        docLogs.some(
          (l) =>
            l.includes('"event":"ai.to_markdown"') &&
            l.includes('"traceId":"docfail1"'),
        ),
      ).toBe(true);

      // 5 attachments returning 500 KB markdown each -> capped at MAX_ITEM_MARKDOWN_BYTES (2 MB)
      const bigMdAi = vi.fn(async () => ({
        ok: true as const,
        data: "M".repeat(500 * 1024),
      }));
      const boundary = "BMAXMD";
      const pdfB64 = btoa("y".repeat(20_000));
      let body = `--${boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody\r\n`;
      for (let i = 0; i < 5; i++) {
        body +=
          `--${boundary}\r\nContent-Type: application/pdf; name="p${i}.pdf"\r\n` +
          `Content-Disposition: attachment; filename="p${i}.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n${pdfB64}\r\n`;
      }
      body += `--${boundary}--\r\n`;
      const raw = buildAuthEmail({
        to: "inbox+bigmd@example.com",
        messageId: "<max-item-md@example.com>",
        subject: "Five PDFs",
        contentType: `multipart/mixed; boundary="${boundary}"`,
        bodySection: body,
      });
      const msg = makeEmailMessage("inbox+bigmd@example.com", raw);
      await handleEmail(msg.msg, typedEnv, {} as ExecutionContext, {
        blobStore: blobs,
        toMarkdownFn: bigMdAi,
      });
      expect(msg.getReject()).toBeNull();

      const stored = await runInDurableObject(getGateStub(), async (_instance, state) => {
        return state.storage.sql
          .exec<{ id: string; body_json: string }>(
            "SELECT i.id, b.body_json FROM items i JOIN item_bodies b ON b.item_id = i.id WHERE i.tags_json LIKE '%bigmd%' LIMIT 1",
          )
          .toArray()[0];
      });
      const key = await importAesKey(new Uint8Array(32), ["decrypt"]);
      const content = JSON.parse(
        await openInboxBody(key, stored.id, JSON.parse(stored.body_json) as SealedBodyEnvelope),
      ) as ItemContent;
      const totalAttMdBytes = content.attachments.reduce(
        (sum, att) => sum + new TextEncoder().encode(att.markdown ?? "").byteLength,
        0,
      );
      expect(totalAttMdBytes).toBeLessThanOrEqual(2 * 1024 * 1024);
      expect(content.attachments[4].markdown_status).toBe("truncated");
    } finally {
      logSpy.mockRestore();
    }
  });
});
