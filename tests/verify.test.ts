import { describe, expect, it } from "vitest";
import { LIMITS } from "../src/config";
import { readHeaderBlock, verifyHeaders } from "../src/ingest/verify";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const DEFAULT_OPTS = {
  envelopeTo: "inbox+tax@example.com",
  allowedSenders: ["owner@proton.me"],
};

function makeStream(chunks: Uint8Array[]): {
  stream: ReadableStream<Uint8Array>;
  getPullCount: () => number;
  wasCancelled: () => boolean;
} {
  let index = 0;
  let pulls = 0;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        pulls++;
        if (index < chunks.length) {
          controller.enqueue(chunks[index++]);
        } else {
          controller.close();
        }
      },
      cancel() {
        cancelled = true;
      },
    },
    { highWaterMark: 0 },
  );
  return {
    stream,
    getPullCount: () => pulls,
    wasCancelled: () => cancelled,
  };
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Mirrors the exact live Cloudflare header layout captured in spikes/email-auth/README.md:
 * received, arc-seal, arc-message-signature, arc-authentication-results, received-spf,
 * authentication-results, x-cf-spamh-score, then sender headers.
 */
function buildCloudflareHeaders(overrides: {
  arcAuthResults?: string | null;
  authResults?: string | null;
  prefixBeforeAr?: string[];
  prefixBeforeArc?: string[];
  extraAfterAr?: string[];
  from?: string[];
  to?: string[];
  messageId?: string[];
  eol?: string;
} = {}): string {
  const eol = overrides.eol ?? "\r\n";
  const lines: string[] = [
    ...(overrides.prefixBeforeArc ?? []),
    "Received: from mail.proton.me (mail.proton.me [185.70.42.1]) by mx.cloudflare.net with ESMTPS",
    "ARC-Seal: i=1; a=rsa-sha256; s=arc2022; d=mx.cloudflare.net; cv=none",
    "ARC-Message-Signature: i=1; a=rsa-sha256; s=arc2022; d=mx.cloudflare.net",
  ];
  if (overrides.arcAuthResults !== null) {
    lines.push(
      `ARC-Authentication-Results: ${
        overrides.arcAuthResults ??
        "i=1; mx.cloudflare.net; dkim=pass header.d=proton.me; dmarc=pass (p=quarantine sp=none dis=none) header.from=proton.me"
      }`,
    );
  }
  lines.push("Received-SPF: pass (mx.cloudflare.net: domain of proton.me designates 185.70.42.1)");
  if (overrides.prefixBeforeAr) {
    lines.push(...overrides.prefixBeforeAr);
  }
  if (overrides.authResults !== null) {
    lines.push(
      `Authentication-Results: ${
        overrides.authResults ??
        "mx.cloudflare.net; dkim=pass header.d=proton.me; dmarc=pass (p=quarantine sp=none dis=none) header.from=proton.me"
      }`,
    );
  }
  lines.push("X-CF-SpamH-Score: 0.1");
  if (overrides.extraAfterAr) {
    lines.push(...overrides.extraAfterAr);
  }
  const fromLines = overrides.from ?? ["From: Owner <owner@proton.me>"];
  const toLines = overrides.to ?? ["To: inbox+tax@example.com"];
  const midLines = overrides.messageId ?? ["Message-ID: <msg-001@proton.me>"];
  lines.push(...fromLines, ...toLines, "Subject: Test invoice", ...midLines);
  return lines.join(eol) + eol;
}

describe("readHeaderBlock", () => {
  it("splits CRLF blank line and preserves rawPrefix + open reader", async () => {
    const headers = "From: owner@proton.me\r\nTo: inbox@example.com\r\n";
    const body1 = "hello ";
    const body2 = "world";
    const full = headers + "\r\n" + body1 + body2;
    const { stream, wasCancelled } = makeStream([
      encoder.encode(headers + "\r\n" + body1),
      encoder.encode(body2),
    ]);

    const res = await readHeaderBlock(stream);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(decoder.decode(res.headerBytes)).toBe(headers);
    expect(decoder.decode(res.remainderPrefix)).toBe(body1);
    expect(decoder.decode(res.rawPrefix)).toBe(headers + "\r\n" + body1);
    expect(wasCancelled()).toBe(false);

    const rest = await res.reader.read();
    expect(rest.done).toBe(false);
    expect(decoder.decode(rest.value!)).toBe(body2);
    expect(decoder.decode(concatBytes([res.rawPrefix, rest.value!]))).toBe(full);
    const done = await res.reader.read();
    expect(done.done).toBe(true);
  });

  it("handles \\r\\n\\r\\n split across two chunks", async () => {
    const chunk1 = "A: 1\r\n";
    const chunk2 = "\r\nbody bytes";
    const { stream } = makeStream([encoder.encode(chunk1), encoder.encode(chunk2)]);

    const res = await readHeaderBlock(stream);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(decoder.decode(res.headerBytes)).toBe("A: 1\r\n");
    expect(decoder.decode(res.remainderPrefix)).toBe("body bytes");
    expect(decoder.decode(res.rawPrefix)).toBe(chunk1 + chunk2);
  });

  it("handles \\r\\n\\r\\n split mid-CRLF", async () => {
    const chunk1 = "A: 1\r\n\r";
    const chunk2 = "\nbody bytes";
    const { stream } = makeStream([encoder.encode(chunk1), encoder.encode(chunk2)]);

    const res = await readHeaderBlock(stream);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(decoder.decode(res.headerBytes)).toBe("A: 1\r\n");
    expect(decoder.decode(res.remainderPrefix)).toBe("body bytes");
    expect(decoder.decode(res.rawPrefix)).toBe(chunk1 + chunk2);
  });

  it("handles \\n\\n and mixed line endings", async () => {
    for (const [hdr, sep] of [
      ["A: 1\nB: 2\n", "\n"],
      ["A: 1\r\n", "\n"],
      ["A: 1\n", "\r\n"],
    ] as const) {
      const { stream } = makeStream([encoder.encode(hdr + sep + "body")]);
      const res = await readHeaderBlock(stream);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;
      expect(decoder.decode(res.headerBytes)).toBe(hdr);
      expect(decoder.decode(res.remainderPrefix)).toBe("body");
      expect(decoder.decode(res.rawPrefix)).toBe(hdr + sep + "body");
    }
  });

  it("rejects leading blank line (\\r\\n and \\n) and cancels stream", async () => {
    for (const raw of ["\r\nFrom: a@b\r\n\r\nbody", "\nFrom: a@b\n\nbody"]) {
      const { stream, wasCancelled } = makeStream([encoder.encode(raw)]);
      const res = await readHeaderBlock(stream);
      expect(res).toEqual({ ok: false, errorCode: "leading_blank_line" });
      expect(wasCancelled()).toBe(true);
    }
  });

  it("rejects EOF with no blank line and empty stream", async () => {
    for (const chunks of [[], [encoder.encode("From: a@b\r\nTo: c@d\r\n")]]) {
      const { stream } = makeStream(chunks);
      const res = await readHeaderBlock(stream);
      expect(res).toEqual({ ok: false, errorCode: "missing_header_terminator" });
    }
  });

  it("rejects header block > 64 KB without pulling subsequent body chunks", async () => {
    const bigHeaderChunk = encoder.encode("X-Pad: " + "a".repeat(LIMITS.HEADER_BYTES) + "\r\n");
    const bodyChunk1 = encoder.encode("should never be pulled 1");
    const bodyChunk2 = encoder.encode("should never be pulled 2");
    const { stream, getPullCount, wasCancelled } = makeStream([
      bigHeaderChunk,
      bodyChunk1,
      bodyChunk2,
    ]);

    const res = await readHeaderBlock(stream);
    expect(res).toEqual({ ok: false, errorCode: "header_block_too_large" });
    expect(getPullCount()).toBe(1);
    expect(wasCancelled()).toBe(true);
  });

  it("stops pulling at exact 64 KB boundary when no terminator seen yet", async () => {
    const line = "X-Pad: " + "a".repeat(1015) + "\r\n"; // 1024 bytes
    const chunk1 = encoder.encode(line.repeat(64)); // exactly 65536 bytes
    const bodyChunk = encoder.encode("body never pulled");
    const { stream, getPullCount, wasCancelled } = makeStream([chunk1, bodyChunk]);

    const res = await readHeaderBlock(stream);
    expect(res).toEqual({ ok: false, errorCode: "header_block_too_large" });
    expect(getPullCount()).toBe(1);
    expect(wasCancelled()).toBe(true);
  });

  it("accepts a single oversized chunk when the blank line completes within 64 KB", async () => {
    const header = "A: 1\r\n";
    const body = "B".repeat(LIMITS.HEADER_BYTES + 1024);
    const { stream } = makeStream([encoder.encode(header + "\r\n" + body)]);

    const res = await readHeaderBlock(stream);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(decoder.decode(res.headerBytes)).toBe(header);
    expect(res.remainderPrefix.byteLength).toBe(body.length);
  });

  it("caps header bytes plus terminator identically across chunk boundaries", async () => {
    const hdr = "X: " + "a".repeat(60) + "\r\n"; // 65 bytes
    const full = encoder.encode(hdr + "\r\nbody"); // header + CRLF = 67 bytes
    const exactMax = hdr.length + 2;

    // Single chunk and splits before / inside the CRLF terminator all accept at exactMax.
    for (const splitAt of [full.byteLength, hdr.length, hdr.length + 1]) {
      const chunks =
        splitAt === full.byteLength
          ? [full]
          : [full.subarray(0, splitAt), full.subarray(splitAt)];
      const { stream } = makeStream(chunks);
      const res = await readHeaderBlock(stream, exactMax);
      expect(res.ok).toBe(true);
      if (!res.ok) continue;
      expect(res.headerBytes.byteLength).toBe(hdr.length);
      expect(decoder.decode(res.remainderPrefix)).toBe("body");
    }

    // Both single chunk and split mid-CRLF reject at exactMax - 1 (no extra pull on split).
    const singleTooSmall = makeStream([full]);
    expect(await readHeaderBlock(singleTooSmall.stream, exactMax - 1)).toEqual({
      ok: false,
      errorCode: "header_block_too_large",
    });

    const splitTooSmall = makeStream([
      full.subarray(0, hdr.length + 1),
      full.subarray(hdr.length + 1),
    ]);
    expect(await readHeaderBlock(splitTooSmall.stream, exactMax - 1)).toEqual({
      ok: false,
      errorCode: "header_block_too_large",
    });
    expect(splitTooSmall.getPullCount()).toBe(1);
    expect(splitTooSmall.wasCancelled()).toBe(true);
  });
});

describe("verifyHeaders — accept cases", () => {
  it("accepts real-shaped Cloudflare pass (i=1)", () => {
    const raw = buildCloudflareHeaders();
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res).toEqual({
      ok: true,
      mode: "direct",
      from: "owner@proton.me",
      to: "inbox+tax@example.com",
      messageId: "<msg-001@proton.me>",
    });
  });

  it("accepts real-shaped pass with upstream ARC (i=2) before sender headers", () => {
    const raw = buildCloudflareHeaders({
      arcAuthResults:
        "i=2; mx.cloudflare.net; dkim=pass header.d=proton.me; dmarc=pass header.from=proton.me",
      extraAfterAr: [
        "ARC-Seal: i=1; a=rsa-sha256; d=upstream.example; cv=none",
        "ARC-Authentication-Results: i=1; upstream.example; dmarc=none",
      ],
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res).toEqual({
      ok: true,
      mode: "direct",
      from: "owner@proton.me",
      to: "inbox+tax@example.com",
      messageId: "<msg-001@proton.me>",
    });
  });

  it("accepts multi-recipient To header containing envelopeTo (case-insensitive)", () => {
    const raw = buildCloudflareHeaders({
      to: ["To: Someone <other@example.com>, Gate <INBOX+TAX@EXAMPLE.COM>"],
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.to).toBe("inbox+tax@example.com");
  });

  it("accepts LF line endings, folded headers, trailing semicolons, and quoted header.from", () => {
    const raw = buildCloudflareHeaders({
      eol: "\n",
      arcAuthResults:
        "i=1; MX.Cloudflare.NET;\n\tdkim=pass header.d=proton.me;\n dmarc=PASS header.from=\"PROTON.ME\";",
      authResults:
        'mx.cloudflare.net; spf=pass reason="a; dmarc=fail";\r\n\tdmarc=pass (comment) header.from=proton.me;',
      from: ["From: \"Owner, Me\"\n\t<OWNER@PROTON.ME>"],
    });
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeTo: "Inbox+Tax@Example.com",
      allowedSenders: ["Owner@Proton.ME"],
    });
    expect(res).toEqual({
      ok: true,
      mode: "direct",
      from: "owner@proton.me",
      to: "inbox+tax@example.com",
      messageId: "<msg-001@proton.me>",
    });
  });

  it("accepts To header containing envelopeTo inside an RFC 5322 group", () => {
    const raw = buildCloudflareHeaders({
      to: ["To: Routing: other@example.com, inbox+tax@example.com;"],
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.to).toBe("inbox+tax@example.com");
  });
});

describe("verifyHeaders — reject auth & header-position traps", () => {
  it("omits headerNames on non-position rejects", () => {
    const spoof = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults: "mx.cloudflare.net; dmarc=fail header.from=proton.me",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(spoof).toEqual({ ok: false, errorCode: "dmarc_not_pass" });
    expect("headerNames" in spoof).toBe(false);

    const wrongSender = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ from: ["From: other@proton.me"] })),
      DEFAULT_OPTS,
    );
    expect(wrongSender).toEqual({ ok: false, errorCode: "sender_not_allowed" });
    expect("headerNames" in wrongSender).toBe(false);

    const replay = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ to: ["To: victim@example.com"] })),
      DEFAULT_OPTS,
    );
    expect(replay).toEqual({ ok: false, errorCode: "to_mismatch" });
    expect("headerNames" in replay).toBe(false);
  });

  it("rejects plain spoof (dmarc=fail)", () => {
    const raw = buildCloudflareHeaders({
      authResults: "mx.cloudflare.net; dmarc=fail (policy not aligned) header.from=proton.me",
      arcAuthResults: "i=1; mx.cloudflare.net; dmarc=fail (policy not aligned) header.from=proton.me",
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res).toEqual({ ok: false, errorCode: "dmarc_not_pass" });
  });

  it("rejects injected second Authentication-Results claiming dmarc=pass (headers.get trap)", () => {
    const raw = buildCloudflareHeaders({
      authResults: "mx.cloudflare.net; dmarc=fail header.from=proton.me",
      extraAfterAr: [
        "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=proton.me",
      ],
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res).toEqual({ ok: false, errorCode: "dmarc_not_pass" });
  });

  it("rejects injected second ARC-Authentication-Results claiming dmarc=pass", () => {
    const raw = buildCloudflareHeaders({
      arcAuthResults: "i=1; mx.cloudflare.net; dmarc=fail header.from=proton.me",
      extraAfterAr: [
        "ARC-Authentication-Results: i=1; mx.cloudflare.net; dmarc=pass header.from=proton.me",
      ],
    });
    const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
    expect(res).toEqual({ ok: false, errorCode: "dmarc_not_pass" });
  });

  it("rejects dmarc=pass hidden in nested comment, escaped paren, or quoted string", () => {
    const cases: Array<{ value: string; expected: string }> = [
      {
        value: "mx.cloudflare.net; dmarc=fail (a (dmarc=pass) b) header.from=proton.me",
        expected: "dmarc_not_pass",
      },
      {
        value: "mx.cloudflare.net; dmarc=fail (a \\) ; dmarc=pass) header.from=proton.me",
        expected: "dmarc_not_pass",
      },
      {
        value: 'mx.cloudflare.net; spf=pass reason="foo; dmarc=pass header.from=proton.me"',
        expected: "dmarc_missing",
      },
      {
        value: "mx.cloudflare.net; (dmarc=pass header.from=proton.me) spf=pass",
        expected: "dmarc_missing",
      },
    ];
    for (const c of cases) {
      const raw = buildCloudflareHeaders({ authResults: c.value });
      const res = verifyHeaders(encoder.encode(raw), DEFAULT_OPTS);
      expect(res).toEqual({ ok: false, errorCode: c.expected });
    }
  });

  it("rejects unbalanced comments, unclosed quotes, and stray backslashes fail-closed", () => {
    const badValues = [
      "mx.cloudflare.net; dmarc=pass (unclosed header.from=proton.me",
      "mx.cloudflare.net; dmarc=pass ) header.from=proton.me",
      'mx.cloudflare.net; dmarc=pass header.from="proton.me',
      "mx.cloudflare.net; dmarc=pass \\ header.from=proton.me",
    ];
    for (const val of badValues) {
      const resAr = verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ authResults: val })),
        DEFAULT_OPTS,
      );
      expect(resAr).toEqual({ ok: false, errorCode: "invalid_ar_syntax" });

      const resArc = verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ arcAuthResults: `i=1; ${val}` })),
        DEFAULT_OPTS,
      );
      expect(resArc).toEqual({ ok: false, errorCode: "invalid_arc_syntax" });
    }
  });

  it("rejects multiple dmarc= clauses in AR or ARC", () => {
    for (const clause of [
      "dmarc=fail header.from=proton.me; dmarc=pass header.from=proton.me",
      "dmarc=pass header.from=proton.me; dmarc=pass header.from=proton.me",
    ]) {
      const resAr = verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ authResults: `mx.cloudflare.net; ${clause}` })),
        DEFAULT_OPTS,
      );
      expect(resAr).toEqual({ ok: false, errorCode: "dmarc_multiple" });

      const resArc = verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({ arcAuthResults: `i=1; mx.cloudflare.net; ${clause}` }),
        ),
        DEFAULT_OPTS,
      );
      expect(resArc).toEqual({ ok: false, errorCode: "dmarc_multiple" });
    }
  });

  it("rejects missing AR or missing ARC and includes sanitized headerNames", () => {
    const noAr = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ authResults: null })),
      DEFAULT_OPTS,
    );
    expect(noAr.ok).toBe(false);
    if (!noAr.ok) {
      expect(noAr.errorCode).toBe("missing_ar");
      expect(noAr.headerNames).toBeDefined();
      expect(noAr.headerNames).toContain("received");
      expect(noAr.headerNames).not.toContain("authentication-results");
    }

    const noArc = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ arcAuthResults: null })),
      DEFAULT_OPTS,
    );
    expect(noArc.ok).toBe(false);
    if (!noArc.ok) {
      expect(noArc.errorCode).toBe("missing_arc");
      expect(noArc.headerNames).toBeDefined();
      expect(noArc.headerNames).toContain("received");
      expect(noArc.headerNames).not.toContain("arc-authentication-results");
    }
  });

  it("rejects invalid ARC instance numbers (i=0, negative, leading zero, non-integer, quoted, missing)", () => {
    const badArcValues = [
      "i=0; mx.cloudflare.net; dmarc=pass header.from=proton.me",
      "i=-1; mx.cloudflare.net; dmarc=pass header.from=proton.me",
      "i=01; mx.cloudflare.net; dmarc=pass header.from=proton.me",
      "i=1a; mx.cloudflare.net; dmarc=pass header.from=proton.me",
      'i="1"; mx.cloudflare.net; dmarc=pass header.from=proton.me',
      "mx.cloudflare.net; dmarc=pass header.from=proton.me",
    ];
    for (const val of badArcValues) {
      const res = verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ arcAuthResults: val })),
        DEFAULT_OPTS,
      );
      expect(res).toEqual({ ok: false, errorCode: "invalid_arc_instance" });
    }
  });

  it("rejects untrusted authserv-id and comment-split authserv-id", () => {
    const badIds = [
      "evil.example",
      "mx.cloudflare.net.evil.example",
      "mx.cloudflare.net/1.0",
      '"mx.cloudflare.net"',
      "mx(comment).cloudflare.net",
      "mx.cloudflare.net extra",
    ];
    for (const id of badIds) {
      const resAr = verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            authResults: `${id}; dmarc=pass header.from=proton.me`,
          }),
        ),
        DEFAULT_OPTS,
      );
      expect(resAr).toEqual({ ok: false, errorCode: "untrusted_authserv_id" });

      const resArc = verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            arcAuthResults: `i=1; ${id}; dmarc=pass header.from=proton.me`,
          }),
        ),
        DEFAULT_OPTS,
      );
      expect(resArc).toEqual({ ok: false, errorCode: "untrusted_authserv_id" });
    }
  });

  it("rejects non-trace field before AR or ARC with sanitized, capped headerNames", () => {
    const spamTrace = Array.from({ length: 25 }, (_, i) => `Received: hop ${i}`);
    const beforeAr = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          prefixBeforeAr: [...spamTrace, "X-Custom: 1"],
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(beforeAr.ok).toBe(false);
    if (!beforeAr.ok) {
      expect(beforeAr.errorCode).toBe("non_trace_before_ar");
      expect(beforeAr.headerNames).toBeDefined();
      expect(beforeAr.headerNames!.length).toBe(20);
    }

    const beforeArc = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          prefixBeforeArc: ["X-Injected: 1"],
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(beforeArc.ok).toBe(false);
    if (!beforeArc.ok) {
      expect(beforeArc.errorCode).toBe("non_trace_before_arc");
      expect(beforeArc.headerNames).toEqual([
        "x-injected",
        "received",
        "arc-seal",
        "arc-message-signature",
      ]);
    }

    const xCfBeforeAr = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          prefixBeforeAr: ["X-CF-SpamH-Score: 0.0"],
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(xCfBeforeAr.ok).toBe(false);
    if (!xCfBeforeAr.ok) {
      expect(xCfBeforeAr.errorCode).toBe("non_trace_before_ar");
    }
  });

  it("rejects header.from domain mismatch, missing header.from, and conflicting duplicates", () => {
    const mismatchAr = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults: "mx.cloudflare.net; dmarc=pass header.from=evil.example",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(mismatchAr).toEqual({ ok: false, errorCode: "dmarc_domain_mismatch" });

    const mismatchArc = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          arcAuthResults: "i=1; mx.cloudflare.net; dmarc=pass header.from=evil.example",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(mismatchArc).toEqual({ ok: false, errorCode: "dmarc_domain_mismatch" });

    const missingHeaderFrom = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults: "mx.cloudflare.net; dmarc=pass",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(missingHeaderFrom).toEqual({ ok: false, errorCode: "dmarc_domain_mismatch" });

    const dupHeaderFrom = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults:
            "mx.cloudflare.net; dmarc=pass header.from=proton.me header.from=evil.example",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(dupHeaderFrom).toEqual({ ok: false, errorCode: "dmarc_domain_mismatch" });
  });

  it("rejects quoted dmarc result and malformed trailing tokens in dmarc clause", () => {
    const quotedPass = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults: 'mx.cloudflare.net; dmarc="pass" header.from=proton.me',
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(quotedPass).toEqual({ ok: false, errorCode: "invalid_ar_syntax" });

    const trailingJunk = verifyHeaders(
      encoder.encode(
        buildCloudflareHeaders({
          authResults: "mx.cloudflare.net; dmarc=pass header.from=proton.me junk",
        }),
      ),
      DEFAULT_OPTS,
    );
    expect(trailingJunk).toEqual({ ok: false, errorCode: "invalid_ar_syntax" });
  });
});

describe("verifyHeaders — reject syntax, From, To (DKIM replay), Message-ID", () => {
  it("rejects obsolete whitespace before colon and malformed header lines", () => {
    const obsoleteFrom = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ from: ["From : owner@proton.me"] })),
      DEFAULT_OPTS,
    );
    expect(obsoleteFrom).toEqual({ ok: false, errorCode: "invalid_header_syntax" });

    const obsoleteTo = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ to: ["To : inbox+tax@example.com"] })),
      DEFAULT_OPTS,
    );
    expect(obsoleteTo).toEqual({ ok: false, errorCode: "invalid_header_syntax" });

    const leadingContinuation = verifyHeaders(
      encoder.encode(" folded: value\r\n" + buildCloudflareHeaders()),
      DEFAULT_OPTS,
    );
    expect(leadingContinuation).toEqual({ ok: false, errorCode: "invalid_header_syntax" });

    const bareCr = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ extraAfterAr: ["X-Bad: a\rb"] })),
      DEFAULT_OPTS,
    );
    expect(bareCr).toEqual({ ok: false, errorCode: "invalid_header_syntax" });

    const nulByte = verifyHeaders(
      encoder.encode(buildCloudflareHeaders({ extraAfterAr: ["X-Bad: a\0b"] })),
      DEFAULT_OPTS,
    );
    expect(nulByte).toEqual({ ok: false, errorCode: "invalid_header_syntax" });

    const body = encoder.encode(buildCloudflareHeaders());
    const withBom = new Uint8Array(3 + body.byteLength);
    withBom.set([0xef, 0xbb, 0xbf], 0);
    withBom.set(body, 3);
    expect(verifyHeaders(withBom, DEFAULT_OPTS)).toEqual({
      ok: false,
      errorCode: "invalid_header_syntax",
    });
  });

  it("rejects missing, duplicate, multi-address, group, invalid, and disallowed From", () => {
    expect(
      verifyHeaders(encoder.encode(buildCloudflareHeaders({ from: [] })), DEFAULT_OPTS),
    ).toEqual({ ok: false, errorCode: "missing_from" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            from: ["From: owner@proton.me", "From: owner@proton.me"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "duplicate_from" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            from: ["From: owner@proton.me, other@proton.me"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "invalid_from" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            from: ["From: Team: owner@proton.me;"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "invalid_from" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            from: ["From: not-an-email"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "invalid_from" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            from: ["From: stranger@proton.me"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "sender_not_allowed" });
  });

  it("rejects DKIM replay (To mismatch), missing To, duplicate To, and invalid To", () => {
    expect(
      verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ to: ["To: other@example.com"] })),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "to_mismatch" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            to: ["To: inbox+tax@example.com", "To: inbox+tax@example.com"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "duplicate_to" });

    expect(
      verifyHeaders(encoder.encode(buildCloudflareHeaders({ to: [] })), DEFAULT_OPTS),
    ).toEqual({ ok: false, errorCode: "missing_to" });

    expect(
      verifyHeaders(encoder.encode(buildCloudflareHeaders({ to: ["To:   "] })), DEFAULT_OPTS),
    ).toEqual({ ok: false, errorCode: "invalid_to" });
  });

  it("rejects missing, duplicate, and empty Message-ID", () => {
    expect(
      verifyHeaders(encoder.encode(buildCloudflareHeaders({ messageId: [] })), DEFAULT_OPTS),
    ).toEqual({ ok: false, errorCode: "missing_message_id" });

    expect(
      verifyHeaders(
        encoder.encode(
          buildCloudflareHeaders({
            messageId: ["Message-ID: <1@proton.me>", "Message-ID: <2@proton.me>"],
          }),
        ),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "duplicate_message_id" });

    expect(
      verifyHeaders(
        encoder.encode(buildCloudflareHeaders({ messageId: ["Message-ID:   \t "] })),
        DEFAULT_OPTS,
      ),
    ).toEqual({ ok: false, errorCode: "invalid_message_id" });
  });
});

describe("verifyHeaders — Proton auto-forward (inbox only)", () => {
  const OWNER = "owner@proton.me";
  const ENVELOPE_TO = "inbox+linkedin+jobs@example.com";
  const ENVELOPE_FROM =
    "owner=proton.me+inbox+linkedin+jobs=example.com@forward.protonmail.ch";

  function buildProtonForwardHeaders(
    overrides: {
      envelopeFrom?: string;
      arcAuthResults?: string | null;
      authResults?: string | null;
      prefixBeforeAr?: string[];
      extraAfterAr?: string[];
      xPmForwardedFrom?: string[];
      from?: string[];
      to?: string[];
      messageId?: string[];
    } = {},
  ): string {
    const mailFrom = overrides.envelopeFrom ?? ENVELOPE_FROM;
    const defaultSpf = `spf=pass (mx.cloudflare.net: domain of mail-43164.protonmail.ch designates 185.70.43.164 as permitted sender) smtp.helo=mail-43164.protonmail.ch; spf=pass (mx.cloudflare.net: domain of ${mailFrom} designates 185.70.43.164 as permitted sender) smtp.mailfrom="${mailFrom}"; arc=fail smtp.remote-ip=185.70.43.164; dmarc=fail header.from=vendor.example`;
    return buildCloudflareHeaders({
      arcAuthResults:
        overrides.arcAuthResults === undefined
          ? `i=2; mx.cloudflare.net; ${defaultSpf}`
          : overrides.arcAuthResults,
      authResults:
        overrides.authResults === undefined
          ? `mx.cloudflare.net; ${defaultSpf}`
          : overrides.authResults,
      prefixBeforeAr: overrides.prefixBeforeAr,
      extraAfterAr: [
        ...(overrides.xPmForwardedFrom ?? [`X-Pm-Forwarded-From: ${OWNER}`]),
        "ARC-Seal: i=1; a=rsa-sha256; d=forward.protonmail.ch; s=proton1; cv=none",
        "ARC-Authentication-Results: i=1; mail.protonmail.ch; dmarc=pass header.from=vendor.example",
        ...(overrides.extraAfterAr ?? []),
      ],
      from: overrides.from ?? ["From: Job Alerts <jobalerts@vendor.example>"],
      to: overrides.to ?? [`To: Owner <${OWNER}>`],
      messageId: overrides.messageId ?? ["Message-ID: <job-001@vendor.example>"],
    });
  }

  it("accepts realistic Cloudflare auto-forward headers (i=2, dual spf= clauses, dmarc=fail, arc=fail)", () => {
    const raw = buildProtonForwardHeaders();
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeFrom: ENVELOPE_FROM,
      envelopeTo: ENVELOPE_TO,
      allowedSenders: [OWNER],
    });
    expect(res).toEqual({
      ok: true,
      mode: "proton_auto_forward",
      from: "jobalerts@vendor.example",
      to: ENVELOPE_TO,
      messageId: "<job-001@vendor.example>",
      forwardedBy: OWNER,
    });
  });

  it("accepts when a lower injected X-Pm-Forwarded-From header exists (checks first only)", () => {
    const raw = buildProtonForwardHeaders({
      xPmForwardedFrom: [
        `X-Pm-Forwarded-From: ${OWNER}`,
        "X-Pm-Forwarded-From: evil@attacker.example",
      ],
    });
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeFrom: ENVELOPE_FROM,
      envelopeTo: ENVELOPE_TO,
      allowedSenders: [OWNER],
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.mode).toBe("proton_auto_forward");
    expect(res.forwardedBy).toBe(OWNER);
  });

  it("accepts case-insensitive envelopeFrom, envelopeTo, smtp.mailfrom, and X-Pm-Forwarded-From", () => {
    const raw = buildProtonForwardHeaders({
      envelopeFrom: ENVELOPE_FROM.toUpperCase(),
      xPmForwardedFrom: ["X-Pm-Forwarded-From: OWNER@PROTON.ME"],
    });
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeFrom: ENVELOPE_FROM.toUpperCase(),
      envelopeTo: ENVELOPE_TO.toUpperCase(),
      allowedSenders: ["Owner@Proton.ME"],
    });
    expect(res).toEqual({
      ok: true,
      mode: "proton_auto_forward",
      from: "jobalerts@vendor.example",
      to: ENVELOPE_TO,
      messageId: "<job-001@vendor.example>",
      forwardedBy: OWNER,
    });
  });

  it("accepts self-sent email auto-forwarded via Proton", () => {
    const envTo = "inbox+test@example.com";
    const envFrom = "owner=proton.me+inbox+test=example.com@forward.protonmail.ch";
    const raw = buildProtonForwardHeaders({
      envelopeFrom: envFrom,
      from: [`From: ${OWNER}`],
      to: [`To: ${OWNER}`],
    });
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeFrom: envFrom,
      envelopeTo: envTo,
      allowedSenders: [OWNER],
    });
    expect(res).toEqual({
      ok: true,
      mode: "proton_auto_forward",
      from: OWNER,
      to: envTo,
      messageId: "<job-001@vendor.example>",
      forwardedBy: OWNER,
    });
  });

  it("rejects vault and invalid/unknown collections with auto_forward_inbox_only", () => {
    for (const target of [
      "vault@example.com",
      "vault+tax@example.com",
      "other@example.com",
      "inbox+bad_tag@example.com",
    ]) {
      const [local, domain] = target.split("@");
      const envFrom = `owner=proton.me+${local}=${domain}@forward.protonmail.ch`;
      const raw = buildProtonForwardHeaders({ envelopeFrom: envFrom });
      const res = verifyHeaders(encoder.encode(raw), {
        envelopeFrom: envFrom,
        envelopeTo: target,
        allowedSenders: [OWNER],
      });
      expect(res).toEqual({ ok: false, errorCode: "auto_forward_inbox_only" });
    }
  });

  it("rejects mismatched owner or mismatched target in envelopeFrom", () => {
    for (const badFrom of [
      "other=proton.me+inbox+linkedin+jobs=example.com@forward.protonmail.ch",
      "owner=proton.me+inbox+other=example.com@forward.protonmail.ch",
    ]) {
      const raw = buildProtonForwardHeaders({ envelopeFrom: badFrom });
      const res = verifyHeaders(encoder.encode(raw), {
        envelopeFrom: badFrom,
        envelopeTo: ENVELOPE_TO,
        allowedSenders: [OWNER],
      });
      expect(res).toEqual({ ok: false, errorCode: "auto_forward_envelope_mismatch" });
    }
  });

  it("rejects spf=fail, spf=softfail, and spf=none on smtp.mailfrom even when smtp.helo passes", () => {
    for (const verdict of ["fail", "softfail", "none"]) {
      const badClause = `spf=pass smtp.helo=mail.protonmail.ch; spf=${verdict} smtp.mailfrom="${ENVELOPE_FROM}"`;
      const rawAr = buildProtonForwardHeaders({
        authResults: `mx.cloudflare.net; ${badClause}`,
      });
      expect(
        verifyHeaders(encoder.encode(rawAr), {
          envelopeFrom: ENVELOPE_FROM,
          envelopeTo: ENVELOPE_TO,
          allowedSenders: [OWNER],
        }),
      ).toEqual({ ok: false, errorCode: "spf_not_pass" });

      const rawArc = buildProtonForwardHeaders({
        arcAuthResults: `i=2; mx.cloudflare.net; ${badClause}`,
      });
      expect(
        verifyHeaders(encoder.encode(rawArc), {
          envelopeFrom: ENVELOPE_FROM,
          envelopeTo: ENVELOPE_TO,
          allowedSenders: [OWNER],
        }),
      ).toEqual({ ok: false, errorCode: "spf_not_pass" });
    }
  });

  it("rejects missing or multiple smtp.mailfrom SPF clauses", () => {
    const onlyHelo = buildProtonForwardHeaders({
      authResults: "mx.cloudflare.net; spf=pass smtp.helo=mail.protonmail.ch",
    });
    expect(
      verifyHeaders(encoder.encode(onlyHelo), {
        envelopeFrom: ENVELOPE_FROM,
        envelopeTo: ENVELOPE_TO,
        allowedSenders: [OWNER],
      }),
    ).toEqual({ ok: false, errorCode: "spf_missing" });

    const twoMailFrom = buildProtonForwardHeaders({
      authResults: `mx.cloudflare.net; spf=pass smtp.mailfrom="${ENVELOPE_FROM}"; spf=pass smtp.mailfrom="${ENVELOPE_FROM}"`,
    });
    expect(
      verifyHeaders(encoder.encode(twoMailFrom), {
        envelopeFrom: ENVELOPE_FROM,
        envelopeTo: ENVELOPE_TO,
        allowedSenders: [OWNER],
      }),
    ).toEqual({ ok: false, errorCode: "spf_multiple" });
  });

  it("rejects smtp.mailfrom mismatching envelopeFrom in AR or ARC", () => {
    const other =
      "owner=proton.me+inbox+other=example.com@forward.protonmail.ch";
    const mismatchAr = buildProtonForwardHeaders({
      authResults: `mx.cloudflare.net; spf=pass smtp.mailfrom="${other}"`,
    });
    expect(
      verifyHeaders(encoder.encode(mismatchAr), {
        envelopeFrom: ENVELOPE_FROM,
        envelopeTo: ENVELOPE_TO,
        allowedSenders: [OWNER],
      }),
    ).toEqual({ ok: false, errorCode: "spf_mailfrom_mismatch" });

    const mismatchArc = buildProtonForwardHeaders({
      arcAuthResults: `i=2; mx.cloudflare.net; spf=pass smtp.mailfrom="${other}"`,
    });
    expect(
      verifyHeaders(encoder.encode(mismatchArc), {
        envelopeFrom: ENVELOPE_FROM,
        envelopeTo: ENVELOPE_TO,
        allowedSenders: [OWNER],
      }),
    ).toEqual({ ok: false, errorCode: "spf_mailfrom_mismatch" });
  });

  it("rejects missing or mismatched X-Pm-Forwarded-From", () => {
    for (const xPmForwardedFrom of [
      [],
      ["X-Pm-Forwarded-From: evil@attacker.example"],
      [`X-Pm-Forwarded-From: Group: ${OWNER};`],
    ]) {
      const raw = buildProtonForwardHeaders({ xPmForwardedFrom });
      expect(
        verifyHeaders(encoder.encode(raw), {
          envelopeFrom: ENVELOPE_FROM,
          envelopeTo: ENVELOPE_TO,
          allowedSenders: [OWNER],
        }),
      ).toEqual({ ok: false, errorCode: "forwarded_from_mismatch" });
    }
  });

  it("still enforces header-position anchor before AR", () => {
    const raw = buildProtonForwardHeaders({
      prefixBeforeAr: ["X-Injected: spoof"],
    });
    const res = verifyHeaders(encoder.encode(raw), {
      envelopeFrom: ENVELOPE_FROM,
      envelopeTo: ENVELOPE_TO,
      allowedSenders: [OWNER],
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.errorCode).toBe("non_trace_before_ar");
    expect(res.headerNames).toContain("x-injected");
  });
});
