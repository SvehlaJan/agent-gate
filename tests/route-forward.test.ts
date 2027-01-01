import { describe, expect, it } from "vitest";
import { routeRecipient } from "../src/ingest/route";
import {
  extractForwardedDate,
  extractForwardedFrom,
  isInlineTextAttachment,
  sanitizeAttachmentFilename,
  shouldKeepAttachment,
  stripHtmlToText,
  stripLeakedHtmlHeaderPrefix,
} from "../src/ingest/forward";
import { LIMITS } from "../src/config";

describe("routeRecipient", () => {
  it("routes bare inbox and vault addresses", () => {
    expect(routeRecipient("inbox@example.com")).toEqual({
      ok: true,
      collection: "inbox",
      tags: [],
    });
    expect(routeRecipient("vault@example.com")).toEqual({
      ok: true,
      collection: "vault",
      tags: [],
    });
    expect(routeRecipient("INBOX@EXAMPLE.COM")).toEqual({
      ok: true,
      collection: "inbox",
      tags: [],
    });
  });

  it("lowercases and deduplicates tags preserving first-seen order", () => {
    expect(routeRecipient("VAULT+Tax+Invoice+tax@example.com")).toEqual({
      ok: true,
      collection: "vault",
      tags: ["tax", "invoice"],
    });
    expect(routeRecipient("inbox+2026-q1+a+b+c+d+a@example.com")).toEqual({
      ok: true,
      collection: "inbox",
      tags: ["2026-q1", "a", "b", "c", "d"],
    });
  });

  it("accepts tags up to 32 chars and exactly 5 unique tags", () => {
    const tag32 = "a".repeat(32);
    expect(routeRecipient(`inbox+${tag32}@example.com`)).toEqual({
      ok: true,
      collection: "inbox",
      tags: [tag32],
    });
    expect(routeRecipient("vault+t1+t2+t3+t4+t5@example.com")).toEqual({
      ok: true,
      collection: "vault",
      tags: ["t1", "t2", "t3", "t4", "t5"],
    });
  });

  it("rejects unknown collections", () => {
    expect(routeRecipient("other@example.com")).toEqual({
      ok: false,
      errorCode: "unknown_collection",
    });
    expect(routeRecipient("archive+tax@example.com")).toEqual({
      ok: false,
      errorCode: "unknown_collection",
    });
    expect(routeRecipient("+tax@example.com")).toEqual({
      ok: false,
      errorCode: "unknown_collection",
    });
  });

  it("rejects invalid tags", () => {
    expect(routeRecipient("inbox+bad_tag@example.com")).toEqual({
      ok: false,
      errorCode: "invalid_tag",
    });
    expect(routeRecipient("inbox+@example.com")).toEqual({
      ok: false,
      errorCode: "invalid_tag",
    });
    expect(routeRecipient("inbox++tax@example.com")).toEqual({
      ok: false,
      errorCode: "invalid_tag",
    });
    expect(routeRecipient("inbox+tax.2026@example.com")).toEqual({
      ok: false,
      errorCode: "invalid_tag",
    });
    expect(routeRecipient(`inbox+${"x".repeat(33)}@example.com`)).toEqual({
      ok: false,
      errorCode: "invalid_tag",
    });
  });

  it("rejects more than 5 unique tags", () => {
    expect(routeRecipient("vault+t1+t2+t3+t4+t5+t6@example.com")).toEqual({
      ok: false,
      errorCode: "too_many_tags",
    });
  });

  it("rejects malformed recipients", () => {
    for (const bad of [
      "",
      "inbox",
      "inbox@",
      "@example.com",
      "inbox@a@example.com",
      "inbox @example.com",
      " inbox@example.com",
      "inbox@example.com ",
      "inbox@example.com\n",
      "inbox+a b@example.com",
    ]) {
      expect(routeRecipient(bad), bad).toEqual({
        ok: false,
        errorCode: "invalid_recipient",
      });
    }
  });
});

describe("extractForwardedFrom", () => {
  it("extracts From from Proton Mail forward block in text", () => {
    const text = [
      "FYI see below",
      "",
      "------- Forwarded Message -------",
      "From: Acme Billing <billing@acme.example>",
      "Date: On Tuesday, December 23rd, 2026 at 10:00 AM",
      "Subject: Invoice #123",
      "To: <owner@example.com>",
    ].join("\r\n");

    expect(extractForwardedFrom(text, null)).toBe(
      "Acme Billing <billing@acme.example>",
    );
  });

  it("extracts From from Gmail forward block in text", () => {
    const text = [
      "---------- Forwarded message ---------",
      "From: Jane Doe <jane@example.org>",
      "Date: Mon, Dec 22, 2026 at 3:14 PM",
      "Subject: Contract",
      "To: owner@example.com",
    ].join("\n");

    expect(extractForwardedFrom(text, null)).toBe(
      "Jane Doe <jane@example.org>",
    );
  });

  it("extracts From from Outlook forward block in text", () => {
    const text = [
      "Here you go.",
      "",
      "-----Original Message-----",
      "From: Support Team <support@vendor.example>",
      "Sent: Tuesday, December 23, 2026 9:00 AM",
      "To: owner@example.com",
      "Subject: Ticket update",
    ].join("\r\n");

    expect(extractForwardedFrom(text, null)).toBe(
      "Support Team <support@vendor.example>",
    );
  });

  it("falls back to tag-stripped html when text is null or lacks a forward marker", () => {
    const html = `
      <!DOCTYPE html>
      <html>
        <head><style>.x { color: red; }</style></head>
        <body>
          <div>---------- Forwarded message ---------</div>
          <div><b>From:</b> Acme &amp; Co &lt;billing@acme.example&gt;</div>
          <div>Date: Tue, 23 Dec 2026</div>
        </body>
      </html>
    `;

    expect(extractForwardedFrom(null, html)).toBe(
      "Acme & Co <billing@acme.example>",
    );
    expect(extractForwardedFrom("Just a short note without marker.", html)).toBe(
      "Acme & Co <billing@acme.example>",
    );
  });

  it("handles html boilerplate before the forward marker", () => {
    const boilerplate = `<style>${"a{color:#fff;}".repeat(300)}</style>`;
    const html = `<html><head>${boilerplate}</head><body><p>------- Forwarded Message -------<br>From: Tax Office &lt;tax@gov.example&gt;<br>Subject: Receipt</p></body></html>`;

    expect(extractForwardedFrom(undefined, html)).toBe(
      "Tax Office <tax@gov.example>",
    );
  });

  it("decodes numeric HTML entities without double-decoding", () => {
    const html =
      "<div>-----Original Message-----</div><div>From: O&#39;Reilly &amp;lt;test&amp;gt; &lt;info@oreilly.example&gt;</div>";

    expect(extractForwardedFrom(null, html)).toBe(
      "O'Reilly &lt;test&gt; <info@oreilly.example>",
    );
  });

  it("returns null when not forwarded or marker has no From line", () => {
    expect(extractForwardedFrom(null, null)).toBeNull();
    expect(
      extractForwardedFrom("Hello world\nFrom: not-a-forward@example.com", null),
    ).toBeNull();
    expect(
      extractForwardedFrom("See the original message for details.", null),
    ).toBeNull();
  });

  it("drops unclosed style, script, and comment blocks truncated at prefix limit", () => {
    const unclosedStyle =
      "<div>hello</div><style>---------- Forwarded message ---------\nFrom: leak@example.com";
    expect(extractForwardedFrom(null, unclosedStyle)).toBeNull();

    const unclosedScript =
      "<div>hello</div><script>---------- Forwarded message ---------\nFrom: leak@example.com";
    expect(extractForwardedFrom(null, unclosedScript)).toBeNull();

    const unclosedComment =
      "<div>hello</div><!-- ---------- Forwarded message ---------\nFrom: leak@example.com";
    expect(extractForwardedFrom(null, unclosedComment)).toBeNull();

    const normalAfterClosed =
      "<style>body{}</style><script>const x=1;</script><!-- note --><p>---------- Forwarded message ---------<br>From: real@example.com</p>";
    expect(extractForwardedFrom(null, normalAfterClosed)).toBe(
      "real@example.com",
    );
  });

  it("handles adversarial repeated unclosed HTML delimiters in linear time", () => {
    for (const payload of [
      "<script>".repeat(2048),
      "<style>".repeat(2048),
      "<!--".repeat(4096),
      "<".repeat(16384),
      "<div>".repeat(3276),
      "<script>" + "</script".repeat(2046) + ">",
      "<style>" + "</style".repeat(2339) + ">",
    ]) {
      const start = Date.now();
      expect(extractForwardedFrom(null, payload)).toBeNull();
      expect(Date.now() - start).toBeLessThan(200);
    }
  });

  it("preserves UTF-16 index alignment with U+0130 (Turkish İ) before script/style tags", () => {
    const prefix = "\u0130".repeat(80);
    const leakedScript = `${prefix}<script>---------- Forwarded message ---------\nFrom: leak@example.com`;
    expect(extractForwardedFrom(null, leakedScript)).toBeNull();

    const closedStyleWithForward = `${prefix}<style>body{}</style>---------- Forwarded message ---------\nFrom: real@example.com`;
    expect(extractForwardedFrom(null, closedStyleWithForward)).toBe(
      "real@example.com",
    );
  });

  it("ignores forward markers well past the top prefix and bounds output length", () => {
    const farText =
      "x".repeat(3000) +
      "\n---------- Forwarded message ---------\nFrom: late@example.com\n";
    expect(extractForwardedFrom(farText, null)).toBeNull();

    const longSender = `${"A".repeat(700)} <long@example.com>`;
    const text = `---------- Forwarded message ---------\nFrom: ${longSender}\n`;
    const result = extractForwardedFrom(text, null);
    expect(result).not.toBeNull();
    expect(result!.length).toBeLessThanOrEqual(500);
  });
});

describe("shouldKeepAttachment", () => {
  it("drops small inline images with contentId", () => {
    for (const mimeType of [
      "image/png",
      "image/jpeg",
      "image/gif",
      "image/webp",
    ]) {
      expect(
        shouldKeepAttachment({
          mimeType,
          disposition: "inline",
          contentId: "<logo@cid>",
          size: LIMITS.DROP_CID_IMAGE_BYTES - 1,
        }),
        mimeType,
      ).toBe(false);
    }
  });

  it("keeps inline cid images at or above 50 KB", () => {
    expect(
      shouldKeepAttachment({
        mimeType: "image/png",
        disposition: "inline",
        contentId: "<photo@cid>",
        size: LIMITS.DROP_CID_IMAGE_BYTES,
      }),
    ).toBe(true);
  });

  it("keeps inline images without contentId", () => {
    expect(
      shouldKeepAttachment({
        mimeType: "image/png",
        disposition: "inline",
        contentId: undefined,
        size: 100,
      }),
    ).toBe(true);
    expect(
      shouldKeepAttachment({
        mimeType: "image/png",
        disposition: "inline",
        contentId: "   ",
        size: 100,
      }),
    ).toBe(true);
  });

  it("keeps disposition=attachment even for small images with contentId", () => {
    expect(
      shouldKeepAttachment({
        mimeType: "image/png",
        disposition: "attachment",
        contentId: "<img@cid>",
        size: 100,
      }),
    ).toBe(true);
  });

  it("keeps pdf, calendar, and rfc822 regardless of disposition or contentId", () => {
    for (const mimeType of [
      "application/pdf",
      "text/calendar",
      "message/rfc822",
    ]) {
      expect(
        shouldKeepAttachment({
          mimeType,
          disposition: "inline",
          contentId: "<doc@cid>",
          size: 512,
        }),
        mimeType,
      ).toBe(true);
    }
  });
});

describe("isInlineTextAttachment", () => {
  it("returns true for allowed text MIME types within 128 KB", () => {
    for (const content_type of [
      "text/calendar",
      "text/calendar; charset=utf-8",
      "text/plain",
      "text/csv",
      "application/json",
      "text/xml",
    ]) {
      expect(
        isInlineTextAttachment({
          filename: "file.bin",
          content_type,
          size: LIMITS.INLINE_ATTACHMENT_BYTES,
        }),
        content_type,
      ).toBe(true);
    }
  });

  it("returns true for generic or empty MIME with allowed text extensions", () => {
    for (const filename of [
      "event.ICS",
      "notes.txt",
      "data.csv",
      "payload.json",
    ]) {
      expect(
        isInlineTextAttachment({
          filename,
          content_type: "application/octet-stream",
          size: 100,
        }),
        filename,
      ).toBe(true);
      expect(
        isInlineTextAttachment({
          filename,
          content_type: "",
          size: 100,
        }),
        `${filename} (empty mime)`,
      ).toBe(true);
    }
  });

  it("returns false for binary MIME types even with text-like filename", () => {
    expect(
      isInlineTextAttachment({
        filename: "fake.txt",
        content_type: "application/pdf",
        size: 100,
      }),
    ).toBe(false);
    expect(
      isInlineTextAttachment({
        filename: "pic.png",
        content_type: "image/png",
        size: 100,
      }),
    ).toBe(false);
  });

  it("returns false when size exceeds 128 KB or is negative", () => {
    expect(
      isInlineTextAttachment({
        filename: "big.txt",
        content_type: "text/plain",
        size: LIMITS.INLINE_ATTACHMENT_BYTES + 1,
      }),
    ).toBe(false);
    expect(
      isInlineTextAttachment({
        filename: "neg.txt",
        content_type: "text/plain",
        size: -1,
      }),
    ).toBe(false);
  });
});

describe("sanitizeAttachmentFilename", () => {
  it("strips path prefixes and traversal", () => {
    expect(sanitizeAttachmentFilename("../../etc/passwd", 0)).toBe("passwd");
    expect(sanitizeAttachmentFilename("C:\\temp\\dir\\invoice.pdf", 1)).toBe(
      "invoice.pdf",
    );
    expect(sanitizeAttachmentFilename("foo..bar.pdf", 0)).not.toContain("..");
    expect(sanitizeAttachmentFilename("..", 2)).toBe("attachment-2.bin");
  });

  it("strips quotes, backslashes, CR/LF, control chars, and non-ASCII", () => {
    const dirty = 're"port\\\r\n\x00\x1f\x7fcafé.pdf';
    const clean = sanitizeAttachmentFilename(dirty, 0);
    expect(clean).toMatch(/^[\x20-\x7e]+$/);
    expect(clean).not.toContain('"');
    expect(clean).not.toContain("\\");
    expect(clean).not.toContain("\r");
    expect(clean).not.toContain("\n");
    expect(clean.endsWith(".pdf")).toBe(true);
  });

  it("folds pan-EU Latin diacritics and non-decomposing letters (ß, ø, ł, æ, œ) to ASCII", () => {
    expect(sanitizeAttachmentFilename("Rechnung_Müller_Straße.pdf", 0)).toBe(
      "Rechnung_Muller_Strasse.pdf",
    );
    expect(sanitizeAttachmentFilename("Facture_René_Cœur.pdf", 0)).toBe(
      "Facture_Rene_Coeur.pdf",
    );
    expect(sanitizeAttachmentFilename("Faktura_Søren_Łukasz.pdf", 0)).toBe(
      "Faktura_Soren_Lukasz.pdf",
    );
  });

  it("caps length at 255 chars and preserves extension", () => {
    const longWithExt = `${"a".repeat(300)}.pdf`;
    const res1 = sanitizeAttachmentFilename(longWithExt, 0);
    expect(res1.length).toBe(LIMITS.MAX_FILENAME_CHARS);
    expect(res1.endsWith(".pdf")).toBe(true);

    const longNoExt = "b".repeat(300);
    const res2 = sanitizeAttachmentFilename(longNoExt, 0);
    expect(res2.length).toBe(LIMITS.MAX_FILENAME_CHARS);

    const stemEndsWithDot = `${"a".repeat(250)}.${"b".repeat(50)}.pdf`;
    const res3 = sanitizeAttachmentFilename(stemEndsWithDot, 0);
    expect(res3.length).toBeLessThanOrEqual(LIMITS.MAX_FILENAME_CHARS);
    expect(res3).not.toContain("..");
    expect(res3.endsWith(".pdf")).toBe(true);

    const loneTrailingDot = `${"a".repeat(253)}.${"b".repeat(10)}.`;
    const res4 = sanitizeAttachmentFilename(loneTrailingDot, 0);
    expect(res4.length).toBeLessThanOrEqual(LIMITS.MAX_FILENAME_CHARS);
    expect(res4).not.toContain("..");
    expect(res4.endsWith(".")).toBe(false);
  });

  it("falls back to attachment-<idx>.bin when empty or unusable", () => {
    expect(sanitizeAttachmentFilename(undefined, 0)).toBe("attachment-0.bin");
    expect(sanitizeAttachmentFilename("", 3)).toBe("attachment-3.bin");
    expect(sanitizeAttachmentFilename("   ", 4)).toBe("attachment-4.bin");
    expect(sanitizeAttachmentFilename("...///...", 5)).toBe("attachment-5.bin");
    expect(sanitizeAttachmentFilename("\r\n\x00", 6)).toBe("attachment-6.bin");
  });
});

describe("extractForwardedDate & multilingual US/EU forward markers", () => {
  const refNow = Date.UTC(2026, 11, 25, 12, 0, 0);

  it("extracts DE, FR, ES, IT, NL, PL, and CS forward markers, senders, and dates", () => {
    const deText = [
      "---------- Weitergeleitete Nachricht ---------",
      "Von: Shop <info@shop.example>",
      "Datum: Mo., 18. Nov. 2024 um 09:41 MEZ",
      "Betreff: Rechnung #123",
    ].join("\n");
    expect(extractForwardedFrom(deText, null)).toBe("Shop <info@shop.example>");
    expect(extractForwardedDate(deText, null, refNow)).toBe(
      "2024-11-18T08:41:00.000Z",
    );

    const frText = [
      "---------- Message transféré ---------",
      "De: Boutique <info@boutique.example>",
      "Envoyé: lundi 18 novembre 2024 à 09:41 CET",
      "Objet: Facture #123",
    ].join("\n");
    expect(extractForwardedFrom(frText, null)).toBe("Boutique <info@boutique.example>");
    expect(extractForwardedDate(frText, null, refNow)).toBe(
      "2024-11-18T08:41:00.000Z",
    );

    const esText = [
      "---------- Mensaje reenviado ---------",
      "De: Tienda <info@tienda.example>",
      "Fecha: 18 de noviembre de 2024 a las 09:41 CET",
    ].join("\n");
    expect(extractForwardedFrom(esText, null)).toBe("Tienda <info@tienda.example>");
    expect(extractForwardedDate(esText, null, refNow)).toBe(
      "2024-11-18T08:41:00.000Z",
    );

    const plText = [
      "---------- Przekazywana wiadomość ---------",
      "Od: Sklep <info@sklep.example>",
      "Wysłano: 18 listopada 2024 o 09:41 CET",
    ].join("\n");
    expect(extractForwardedFrom(plText, null)).toBe("Sklep <info@sklep.example>");
    expect(extractForwardedDate(plText, null, refNow)).toBe(
      "2024-11-18T08:41:00.000Z",
    );

    const czText = [
      "---------- Přeposlaná zpráva ---------",
      "Od: Obchod <info@eshop.example>",
      "Datum: po 18. 11. 2024 v 9:41",
      "Předmět: Faktura #123",
    ].join("\n");
    expect(extractForwardedFrom(czText, null)).toBe("Obchod <info@eshop.example>");
    expect(extractForwardedDate(czText, null, refNow)).toBe(
      "2024-11-18T09:41:00.000Z",
    );

    const czMonth = [
      "-----Původní zpráva-----",
      "Od: Banka <noreply@bank.example>",
      "Odesláno: 18. listopadu 2024 v 14:05",
    ].join("\n");
    expect(extractForwardedDate(czMonth, null, refNow)).toBe(
      "2024-11-18T14:05:00.000Z",
    );
  });

  it("parses RFC 2822, ISO, space-ISO, Proton English, Gmail narrow space, and EU dates", () => {
    expect(
      extractForwardedDate(
        "------- Forwarded Message -------\nDate: Mon, 18 Nov 2024 09:41:00 +0100",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T08:41:00.000Z");

    expect(
      extractForwardedDate(
        "------- Forwarded Message -------\nDate: 2024-11-18T09:41:00Z",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T09:41:00.000Z");

    expect(
      extractForwardedDate(
        "------- Forwarded Message -------\nDate: 2024-11-18 09:41:00",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T09:41:00.000Z");

    expect(
      extractForwardedDate(
        "------- Forwarded Message -------\nDate: On Monday, November 18th, 2024 at 09:41",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T09:41:00.000Z");

    // Gmail ICU narrow no-break space \u202f before PM
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: Mon, Nov 18, 2024 at 9:41\u202fPM",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T21:41:00.000Z");

    // Day-first English month
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: 18 Nov 2024 at 09:41",
        null,
        refNow,
      ),
    ).toBe("2024-11-18T09:41:00.000Z");

    // European day-only DD.MM.YYYY
    expect(
      extractForwardedDate(
        "-----Original Message-----\nSent: 04.09.2023",
        null,
        refNow,
      ),
    ).toBe("2023-09-04T00:00:00.000Z");
  });

  it("handles headers longer than 512 chars after marker and HTML fallback", () => {
    const padding = `To: ${"a@example.com, ".repeat(45)}\n`;
    const text = `---------- Forwarded message ---------\nFrom: Acme <a@acme.example>\n${padding}Date: 2023-05-10\n`;
    expect(extractForwardedDate(text, null, refNow)).toBe(
      "2023-05-10T00:00:00.000Z",
    );

    const html =
      "<div>---------- Forwarded message ---------</div><div>Date: 12. 06. 2024 08:30</div>";
    expect(extractForwardedDate(null, html, refNow)).toBe(
      "2024-06-12T08:30:00.000Z",
    );
  });

  it("rejects ambiguous slash dates, invalid calendar dates, < 1990, and > 48h future", () => {
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: 03/04/2024",
        null,
        refNow,
      ),
    ).toBeNull();
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: 31.02.2024",
        null,
        refNow,
      ),
    ).toBeNull();
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: 1989-12-31",
        null,
        refNow,
      ),
    ).toBeNull();
    expect(
      extractForwardedDate(
        "---------- Forwarded message ---------\nDate: 2026-12-30T00:00:00Z",
        null,
        refNow,
      ),
    ).toBeNull();
  });

  it("parses Apple Mail quoted forwards, Czech Apple Mail markers, timezones, and >20KB HTML prefixes", () => {
    const appleRefNow = Date.UTC(2026, 11, 27, 12, 0, 0);

    const appleText = [
      "> Begin forwarded message:",
      ">",
      '> From: "Shop" <orders@shop.example>',
      "> Subject: Order #123",
      ">",
      "> Date: 23 December 2026 at 16:02:28 CET",
      "> To: <user@example.test>",
    ].join("\n");
    expect(extractForwardedFrom(appleText, null)).toBe(
      '"Shop" <orders@shop.example>',
    );
    expect(extractForwardedDate(appleText, null, appleRefNow)).toBe(
      "2026-12-23T15:02:28.000Z",
    );

    const czApple = [
      "Začátek přeposílané zprávy:",
      "Odesílatel: Obchod <info@eshop.example>",
      "Datum: 26. prosince 2026 v 22:15:03 SEČ",
    ].join("\n");
    expect(extractForwardedFrom(czApple, null)).toBe(
      "Obchod <info@eshop.example>",
    );
    expect(extractForwardedDate(czApple, null, appleRefNow)).toBe(
      "2026-12-26T21:15:03.000Z",
    );

    expect(
      extractForwardedDate(
        "Začátek přeposílané zprávy:\nOd: Test <t@example.test>\nDatum: 15. července 2025 ve 12:00 SELČ",
        null,
        appleRefNow,
      ),
    ).toBe("2025-07-15T10:00:00.000Z");

    expect(
      extractForwardedDate(
        "Začátek přeposílané zprávy:\nDatum: 23. 12. 2026 ve 14:30 CET",
        null,
        appleRefNow,
      ),
    ).toBe("2026-12-23T13:30:00.000Z");

    // English AM/PM + numeric/US/EU timezone abbreviations
    expect(
      extractForwardedDate(
        "Begin forwarded message:\nDate: December 26, 2026 at 10:15:03 PM GMT+1",
        null,
        appleRefNow,
      ),
    ).toBe("2026-12-26T21:15:03.000Z");

    expect(
      extractForwardedDate(
        "Begin forwarded message:\nDate: December 26, 2026 at 10:15:03 PM PST",
        null,
        appleRefNow,
      ),
    ).toBe("2026-12-27T06:15:03.000Z");

    expect(
      extractForwardedDate(
        "Begin forwarded message:\nDate: November 18, 2024 at 9:00 AM EST",
        null,
        appleRefNow,
      ),
    ).toBe("2024-11-18T14:00:00.000Z");

    expect(
      extractForwardedDate(
        "Begin forwarded message:\nDate: July 15, 2025 at 9:00 AM PDT",
        null,
        appleRefNow,
      ),
    ).toBe("2025-07-15T16:00:00.000Z");

    expect(
      extractForwardedDate(
        "Begin forwarded message:\nDate: 18 Nov 2024 at 9:41 PM",
        null,
        appleRefNow,
      ),
    ).toBe("2024-11-18T21:41:00.000Z");

    // HTML forward with >20 KB style block before the marker
    const bigStyle = `<style>${".a{color:red}".repeat(1700)}</style>`;
    const bigHtml = `<html><head>${bigStyle}</head><body><div>Begin forwarded message:</div><div>From: Store &lt;s@store.example&gt;</div><div>Date: 23 December 2026 at 16:02:28 CET</div></body></html>`;
    expect(bigStyle.length).toBeGreaterThan(20 * 1024);
    expect(extractForwardedFrom(null, bigHtml)).toBe("Store <s@store.example>");
    expect(extractForwardedDate(null, bigHtml, appleRefNow)).toBe(
      "2026-12-23T15:02:28.000Z",
    );
  });

  it("stripHtmlToText removes scripts/styles/comments linearly and respects maxChars", () => {
    const html =
      "<style>body{color:red}</style><script>alert(1)</script><!-- secret --><div>Hello &amp; <b>world</b></div><p>Line 2</p>";
    expect(stripHtmlToText(html, 100)).toBe("Hello & world\n\nLine 2");
    expect(stripHtmlToText(`<p>${"x".repeat(500)}</p>`, 50).length).toBe(50);
  });

  it("stripLeakedHtmlHeaderPrefix strips leaked X-Pm-* and mail headers before <html>/<!doctype>", () => {
    const linkedInLeak = [
      "wNj0DcNNUzs1JnIlbu91lYWijoIYxWslZWLXY1RVzcm1XBLXN33jRXaCa9J0sfXynNIaQWi2IiOjYy MI0Mj5GUMOATz4EDZDNjFgwMjimQZfX0X-Pm-Origin: external",
      "X-Pm-Transfer-Encryption: TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)",
      "X-Pm-List-Identifier: @jobalerts-noreply@linkedin.com",
      "",
      '<html lang="en"><body><p>Hi</p></body></html>',
    ].join("\n");
    expect(stripLeakedHtmlHeaderPrefix(linkedInLeak)).toBe(
      '<html lang="en"><body><p>Hi</p></body></html>',
    );
    expect(stripHtmlToText(linkedInLeak, 100)).toBe("Hi");

    const angleBracketLeak = [
      "Return-Path: <bounce@linkedin.com>",
      "X-Pm-Origin: external",
      "",
      "<!DOCTYPE html><html><body>Job</body></html>",
    ].join("\r\n");
    expect(stripLeakedHtmlHeaderPrefix(angleBracketLeak)).toBe(
      "<!DOCTYPE html><html><body>Job</body></html>",
    );

    const realHtmlWithHeaderText =
      "<div>X-Pm-Origin: test</div>\n\n<html><body>Keep</body></html>";
    expect(stripLeakedHtmlHeaderPrefix(realHtmlWithHeaderText)).toBe(
      realHtmlWithHeaderText,
    );

    const normalHtml = "  \n<!DOCTYPE html><html><body>Normal</body></html>";
    expect(stripLeakedHtmlHeaderPrefix(normalHtml)).toBe(normalHtml);
  });
});
