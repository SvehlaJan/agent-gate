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
  selectEmailBodyMarkdown,
  stripForwardWrapper,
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
          <a href="https://shop.example/order?id=42&utm_source=email&fbclid=abc">View order</a>
          <a href="javascript:alert(1)">Bad link</a>
          <a href="mailto:help@shop.example">help@shop.example</a>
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
    expect(md).toContain("[View order](https://shop.example/order?id=42)");
    expect(md).not.toContain("utm_source");
    expect(md).not.toContain("fbclid");
    expect(md).not.toContain("javascript:");
    expect(md).toContain("Bad link");
    expect(md).not.toContain("mailto:");
    expect(md).toContain("help@shop.example");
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
      <p>Acme &middot; Metro (Remote) &bull; 1&zwnj;000\u200B employees</p>
      <p><a href="${dirtySearchUrl}">View jobs</a></p>
      <p><a href="https://example.com/a?utm_source=x">https://example.com/a?utm_source=x</a></p>
    `;
    const md = htmlToMarkdown(html);
    expect(md).toContain("[**Senior Engineer**](https://www.linkedin.com/comm/jobs/view/4507054171/)");
    expect(md).toContain("Acme · Metro (Remote) • 1000 employees");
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

  it("handles unclosed tags inside hidden blocks and flushes unclosed tables at EOF", () => {
    expect(
      htmlToMarkdown('<div style="display:none"><p>Preheader</div><div>Real order #12345</div>'),
    ).toBe("Real order #12345");
    expect(
      htmlToMarkdown('<div style="display:none"><div>inner</div>pre</div><p>Visible</p>'),
    ).toBe("Visible");
    expect(
      htmlToMarkdown('<div style="display:none"></span>pre</div><p>Visible</p>'),
    ).toBe("Visible");
    expect(
      htmlToMarkdown("<table><tr><td>Important invoice 100 EUR</td></tr>"),
    ).toBe("Important invoice 100 EUR");
  });

  it("trims collapsed inter-tag HTML spaces while preserving nested lists and pre blocks", () => {
    const html = `
      <div>
        <p>
          First line
          second word
        </p>
        <ul>
          <li>Outer
            <ul>
              <li>Inner bullet</li>
            </ul>
          </li>
        </ul>
        <pre>  keep indent\n    more indent</pre>
      </div>
    `;
    const md = htmlToMarkdown(html);
    for (const line of md.split("\n")) {
      if (line.startsWith("- Inner") || line.startsWith("  - Inner") || line.includes("keep indent") || line.includes("more indent")) {
        continue;
      }
      expect(line, `stray leading space in "${line}"`).not.toMatch(/^ /);
    }
    expect(md).toContain("First line second word");
    expect(md).toContain("- Outer\n  - Inner bullet");
    expect(md).toContain("```\n  keep indent\n    more indent\n```");
  });

  it("handles blockquotes wrapping links, empty-label links, tables, and nested blockquotes", () => {
    const html = `
      <blockquote>
        <p><a href="https://example.com/icon"><img src="https://example.com/i.png" alt=""></a></p>
        <p><a href="https://example.com/doc"><strong>View doc</strong></a></p>
        <p><a href="https://example.com/multi">Line one<br>Line two</a></p>
        <table>
          <tr><th>Item</th><th>Qty</th></tr>
          <tr><td>Widget</td><td>2</td></tr>
        </table>
        <blockquote>
          <p>Quoted reply</p>
        </blockquote>
      </blockquote>
    `;
    const md = htmlToMarkdown(html);
    expect(md).not.toContain("[>");
    expect(md).toContain("> [**View doc**](https://example.com/doc)");
    expect(md).toContain("> [Line one Line two](https://example.com/multi)");
    expect(md).toContain("> | Item | Qty |\n> | --- | --- |\n> | Widget | 2 |");
    expect(md).toContain("> > Quoted reply");
    expect(md.split("\n").some((l) => l === "> ")).toBe(false);
  });

  it("truncates Markdown safely within JSON-serialized byte budget", () => {
    const raw = 'quote " ' + "\n".repeat(200) + " end";
    const trunc = truncateMarkdownToJsonBudget(raw, 5000, 120, "[CUT]");
    expect(trunc.truncated).toBe(true);
    expect(trunc.text.endsWith("[CUT]")).toBe(true);
    expect(encoder.encode(JSON.stringify(trunc.text)).byteLength).toBeLessThanOrEqual(120);
  });
});

describe("stripForwardWrapper & selectEmailBodyMarkdown", () => {
  it("unwraps Proton Mail HTML forwards (header, heading, GFM table, link, and inner quote)", () => {
    const html = `
      <div class="protonmail_quote">
        ------- Forwarded Message -------<br>
        From: Shop Billing &lt;billing@shop.example&gt;<br>
        Date: On Monday, November 18th, 2024 at 09:41 AM<br>
        Subject: Order #42<br>
        To: &lt;owner@example.com&gt;<br>
        <blockquote class="protonmail_quote">
          <h2>Order #42</h2>
          <p><a href="https://shop.example/orders/42">Track order</a></p>
          <table>
            <tr><th>Item</th><th>Price</th></tr>
            <tr><td>Widget</td><td>120 €</td></tr>
          </table>
          <blockquote><p>Previous note from vendor</p></blockquote>
        </blockquote>
      </div>
    `;
    const md = selectEmailBodyMarkdown(null, html)!;
    expect(md).not.toContain("Forwarded Message");
    expect(md).not.toContain("billing@shop.example");
    expect(md).toContain("## Order #42");
    expect(md).toContain("[Track order](https://shop.example/orders/42)");
    expect(md).toContain("| Item | Price |\n| --- | --- |\n| Widget | 120 € |");
    expect(md).toContain("> Previous note from vendor");
    expect(md).not.toContain("> ## Order #42");
  });

  it("unwraps Proton Mail plain-text and Czech forwards", () => {
    const enText = [
      "------- Forwarded Message -------",
      "From: Acme <a@acme.example>",
      "Date: On Monday, November 18th, 2024 at 09:41 AM",
      "Subject: Receipt",
      "To: <owner@example.com>",
      "",
      "> Hello there,",
      ">",
      "> Thanks for your order.",
      "> > Earlier quoted line",
    ].join("\n");
    expect(selectEmailBodyMarkdown(enText, null)).toBe(
      "Hello there,\n\nThanks for your order.\n> Earlier quoted line",
    );

    const czText = [
      "------- Přeposlaná zpráva -------",
      "Od: Obchod <info@eshop.example>",
      "Datum: po 18. 11. 2024 v 9:41",
      "Předmět: Faktura #123",
      "Komu: <owner@example.com>",
      "",
      "> Vaše faktura je v příloze.",
    ].join("\n");
    expect(selectEmailBodyMarkdown(czText, null)).toBe(
      "Vaše faktura je v příloze.",
    );

    const deText = [
      "---------- Weitergeleitete Nachricht ---------",
      "Von: Shop <info@shop.example>",
      "Datum: Mo., 18. Nov. 2024 um 09:41 MEZ",
      "Betreff: Rechnung #123",
      "An: <owner@example.com>",
      "",
      "Ihre Rechnung liegt bei.",
    ].join("\n");
    expect(selectEmailBodyMarkdown(deText, null)).toBe(
      "Ihre Rechnung liegt bei.",
    );

    const frText = [
      "---------- Message transféré ---------",
      "De: Boutique <info@boutique.example>",
      "Envoyé: lundi 18 novembre 2024 à 09:41 CET",
      "Objet: Facture #123",
      "À: <owner@example.com>",
      "",
      "Veuillez trouver votre facture ci-jointe.",
    ].join("\n");
    expect(selectEmailBodyMarkdown(frText, null)).toBe(
      "Veuillez trouver votre facture ci-jointe.",
    );
  });

  it("unwraps Apple Mail EN and CZ double-quoted HTML forwards with blank lines between headers", () => {
    const appleEn = `
      <div><br>
        <blockquote type="cite">
          <div>Begin forwarded message:</div><br>
          <div><b>From: </b>Shop &lt;orders@shop.example&gt;</div>
          <div><b>Subject: </b>Order #123</div><br>
          <div><b>Date: </b>23 December 2026 at 16:02:28 CET</div>
          <div><b>To: </b>&lt;owner@example.com&gt;</div><br>
          <div>
            <blockquote type="cite">
              <p>Your shipment is on the way.</p>
            </blockquote>
          </div>
        </blockquote>
      </div>
    `;
    expect(selectEmailBodyMarkdown(null, appleEn)).toBe(
      "Your shipment is on the way.",
    );

    const appleCz = `
      <div>
        <blockquote type="cite">
          <div>Začátek přeposílané zprávy:</div><br>
          <div><b>Odesílatel: </b>Obchod &lt;info@eshop.example&gt;</div>
          <div><b>Datum: </b>26. prosince 2026 v 22:15:03 SEČ</div><br>
          <blockquote type="cite">
            <p>Zásilka byla odeslána.</p>
          </blockquote>
        </blockquote>
      </div>
    `;
    expect(selectEmailBodyMarkdown(null, appleCz)).toBe(
      "Zásilka byla odeslána.",
    );
  });

  it("strips Gmail header while keeping inner genuine quotes intact", () => {
    const gmail = [
      "---------- Forwarded message ---------",
      "From: Jane Doe <jane@example.org>",
      "Date: Mon, Dec 22, 2026 at 3:14 PM",
      "Subject: Contract",
      "To: owner@example.com",
      "",
      "Please review below:",
      "> Original clause 3",
    ].join("\n");
    expect(selectEmailBodyMarkdown(gmail, null)).toBe(
      "Please review below:\n> Original clause 3",
    );
  });

  it("strips Thunderbird 2-column header table and Outlook EN/CZ markers", () => {
    const thunderbird = `
      <div>-------- Forwarded Message --------
        <table class="moz-email-headers-table">
          <tr><th>Subject:</th><td>Invoice 99</td></tr>
          <tr><th>Date:</th><td>Tue, 01 Dec 2026 09:00:00 +0000</td></tr>
          <tr><th>From:</th><td>Billing &lt;billing@vendor.example&gt;</td></tr>
          <tr><th>To:</th><td>owner@example.com</td></tr>
        </table>
        <p>Invoice total is 49 EUR.</p>
      </div>
    `;
    expect(selectEmailBodyMarkdown(null, thunderbird)).toBe(
      "Invoice total is 49 EUR.",
    );

    const outlookEn = [
      "-----Original Message-----",
      "From: Support <support@vendor.example>",
      "Sent: Tuesday, December 23, 2026 9:00 AM",
      "To: owner@example.com",
      "Subject: Ticket",
      "",
      "Resolved.",
    ].join("\n");
    expect(stripForwardWrapper(outlookEn)).toBe("Resolved.");

    const outlookCz = [
      "-----Původní zpráva-----",
      "Od: Podpora <support@vendor.example>",
      "Odesláno: 18. listopadu 2024 v 14:05",
      "",
      "Vyřešeno.",
    ].join("\n");
    expect(stripForwardWrapper(outlookCz)).toBe("Vyřešeno.");
  });

  it("preserves owner note above forward and dedents uniformly space-indented bodies", () => {
    const withNote = [
      "FYI for tax prep",
      "",
      "---------- Forwarded message ---------",
      "From: Tax <tax@gov.example>",
      "Date: 2026-11-18",
      "",
      "    Line A",
      "      Indented B",
      "    Line C",
    ].join("\n");
    expect(stripForwardWrapper(withNote)).toBe(
      "FYI for tax prep\n\nLine A\n  Indented B\nLine C",
    );

    const wrappedRecipients = [
      "---------- Forwarded message ---------",
      "From: Vendor <v@vendor.example>",
      "To: a@example.com,",
      "    b@example.com",
      "Subject: Hi",
      "",
      "Body text.",
    ].join("\n");
    expect(stripForwardWrapper(wrappedRecipients)).toBe("Body text.");
  });

  it("returns empty string on attachment-only forwards and leaves nested or non-forwarded mail intact", () => {
    const attachOnly = [
      "---------- Forwarded message ---------",
      "From: Billing <b@example.com>",
      "Date: 2026-12-01",
      "Subject: PDF attached",
    ].join("\n");
    expect(selectEmailBodyMarkdown(attachOnly, null)).toBe("");

    const nested = [
      "---------- Forwarded message ---------",
      "From: Outer <outer@example.com>",
      "Subject: Fwd: Inner",
      "",
      "Outer note",
      "",
      "-----Original Message-----",
      "From: Inner <inner@example.com>",
      "Subject: Inner",
      "",
      "Inner body",
    ].join("\n");
    const strippedNested = stripForwardWrapper(nested);
    expect(strippedNested).not.toContain("outer@example.com");
    expect(strippedNested).toContain("Outer note");
    expect(strippedNested).toContain("-----Original Message-----");
    expect(strippedNested).toContain("inner@example.com");
    expect(strippedNested).toContain("Inner body");

    const nonForwardProse =
      "Please see the original message for details.\n\n> A normal quote";
    expect(stripForwardWrapper(nonForwardProse)).toBe(nonForwardProse);
  });

  it("handles adversarial repeated quote/line inputs in linear time", () => {
    const start = Date.now();
    const deepQuotes = `${"> ".repeat(5000)}text`;
    expect(stripForwardWrapper(deepQuotes)).toBe(deepQuotes);
    const manyLines = Array.from({ length: 2000 }, (_, i) => `> line ${i}`).join("\n");
    expect(stripForwardWrapper(manyLines)).toBe(manyLines);
    expect(Date.now() - start).toBeLessThan(200);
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

  it("stores empty markdown on attachment-only inline forward while preserving metadata and raw text", async () => {
    const blobs = new MemoryBlobStore();
    const rawText = [
      "---------- Forwarded message ---------",
      "From: Tax Office <tax@gov.example>",
      "Date: Mon, 18 Nov 2024 09:41:00 +0000",
      "Subject: PDF only",
    ].join("\r\n");
    const raw = buildAuthEmail({
      to: "inbox+fwdonly@example.com",
      messageId: "<attach-only-fwd@example.com>",
      subject: "Fwd: PDF only",
      bodySection: rawText,
    });

    const msg = makeEmailMessage("inbox+fwdonly@example.com", raw);
    await handleEmail(msg.msg, typedEnv, {} as ExecutionContext, {
      blobStore: blobs,
    });
    expect(msg.getReject()).toBeNull();

    const row = await runInDurableObject(getGateStub(), async (_instance, state) => {
      return state.storage.sql
        .exec<{ id: string; metadata_json: string; body_json: string }>(
          "SELECT i.id, i.metadata_json, b.body_json FROM items i JOIN item_bodies b ON b.item_id = i.id LIMIT 1",
        )
        .toArray()[0];
    });
    const meta = JSON.parse(row.metadata_json) as {
      forwarded_from: string | null;
      forwarded_date: string | null;
    };
    expect(meta.forwarded_from).toBe("Tax Office <tax@gov.example>");
    expect(meta.forwarded_date).toBe("2024-11-18T09:41:00.000Z");

    const key = await importAesKey(new Uint8Array(32), ["decrypt"]);
    const content = JSON.parse(
      await openInboxBody(key, row.id, JSON.parse(row.body_json) as SealedBodyEnvelope),
    ) as ItemContent;
    expect(content.markdown).toBe("");
    expect(content.text).toContain("---------- Forwarded message ---------");
    expect(content.text).toContain("From: Tax Office <tax@gov.example>");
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
