#!/usr/bin/env node
/**
 * Local dev RFC 5322 fixture sender for wrangler dev's /cdn-cgi/handler/email endpoint.
 *
 * Zero external dependencies (Node built-in node:crypto + global fetch).
 * Uses only RFC 2606 / synthetic example domains and addresses.
 */
import crypto from "node:crypto";

const VALID_FIXTURES = [
  "newsletter",
  "html-only",
  "ics",
  "pdf",
  "spoof",
  "dkim-replay",
];

const USAGE = `Usage: node scripts/dev-send-email.mjs [options]

Options:
  --fixture <name>   ${VALID_FIXTURES.join("|")}|all (default: all)
  --url <baseUrl>    Target wrangler dev URL (default: http://127.0.0.1:3000)
  --from <address>   Envelope & From address (default: owner@example.test)
  --domain <domain>  Recipient domain (default: example.test)
  --to <address>     Override envelope To address (single-fixture runs)
  -h, --help         Show this help text`;

function parseArgs(argv) {
  const opts = {
    fixture: "all",
    url: "http://127.0.0.1:3000",
    from: "owner@example.test",
    domain: "example.test",
    to: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      console.log(USAGE);
      process.exit(0);
    }
    const readVal = (flag) => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${flag}`);
      return argv[++i];
    };
    if (arg === "--fixture") opts.fixture = readVal(arg);
    else if (arg.startsWith("--fixture=")) opts.fixture = arg.slice(10);
    else if (arg === "--url") opts.url = readVal(arg);
    else if (arg.startsWith("--url=")) opts.url = arg.slice(6);
    else if (arg === "--from") opts.from = readVal(arg);
    else if (arg.startsWith("--from=")) opts.from = arg.slice(7);
    else if (arg === "--domain") opts.domain = readVal(arg);
    else if (arg.startsWith("--domain=")) opts.domain = arg.slice(9);
    else if (arg === "--to") opts.to = readVal(arg);
    else if (arg.startsWith("--to=")) opts.to = arg.slice(5);
    else throw new Error(`Unknown argument: ${arg}`);
  }

  if (opts.fixture !== "all" && !VALID_FIXTURES.includes(opts.fixture)) {
    throw new Error(
      `Invalid --fixture "${opts.fixture}". Expected one of: ${VALID_FIXTURES.join(", ")}, all`,
    );
  }
  if (!opts.from.includes("@")) {
    throw new Error(`Invalid --from address: ${opts.from}`);
  }
  if (opts.to !== null && !opts.to.includes("@")) {
    throw new Error(`Invalid --to address: ${opts.to}`);
  }
  if (!opts.domain || opts.domain.includes("@") || /\s/.test(opts.domain)) {
    throw new Error(`Invalid --domain: ${opts.domain}`);
  }

  // Normalize URL and strip trailing slash.
  let parsedUrl;
  try {
    parsedUrl = new URL(opts.url);
  } catch {
    throw new Error(`Invalid --url: ${opts.url}`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(`Invalid --url protocol: ${parsedUrl.protocol}`);
  }
  opts.url = parsedUrl.origin + parsedUrl.pathname.replace(/\/+$/, "");
  return opts;
}

function buildMinimalPdf() {
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
    (() => {
      const stream = "BT /F1 12 Tf 20 50 Td (Sample Receipt #1001) Tj ET";
      return `4 0 obj\n<< /Length ${Buffer.byteLength(stream, "ascii")} >>\nstream\n${stream}\nendstream\nendobj\n`;
    })(),
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
  ];

  const header = "%PDF-1.4\n";
  const parts = [header];
  const offsets = [0];
  let offset = Buffer.byteLength(header, "ascii");

  for (const obj of objects) {
    offsets.push(offset);
    parts.push(obj);
    offset += Buffer.byteLength(obj, "ascii");
  }

  const xrefOffset = offset;
  let xref = `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    xref += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  parts.push(xref);

  return Buffer.from(parts.join(""), "ascii");
}

function wrapBase64(buffer) {
  const b64 = buffer.toString("base64");
  const lines = [];
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76));
  }
  return lines.join("\r\n");
}

function buildCloudflareHeaders({
  from,
  fromDomain,
  dmarcResult = "pass",
  injectSpoofedAr = false,
  now = new Date(),
}) {
  const epoch = Math.floor(now.getTime() / 1000);
  const queueId = crypto.randomBytes(6).toString("hex");
  const headers = [
    `Received: from mail.${fromDomain} (mail.${fromDomain} [192.0.2.10])`,
    `\tby mx.cloudflare.net with ESMTPS id ${queueId}; ${now.toUTCString()}`,
    `ARC-Seal: i=1; a=rsa-sha256; t=${epoch}; cv=none; d=cloudflare.net; s=arc-2026;`,
    `\tb=dev-smoke-arc-seal`,
    `ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=cloudflare.net;`,
    `\ts=arc-2026; t=${epoch}; h=from:to:subject:date:message-id; bh=dev; b=dev-smoke-arc-sig`,
    `ARC-Authentication-Results: i=1; mx.cloudflare.net;`,
    `\tdkim=${dmarcResult} header.d=${fromDomain}; spf=${dmarcResult} smtp.mailfrom=${from};`,
    `\tdmarc=${dmarcResult} header.from=${fromDomain}`,
    `Received-SPF: ${dmarcResult} (mx.cloudflare.net: domain of ${fromDomain} designates 192.0.2.10)`,
    `\tclient-ip=192.0.2.10;`,
    `Authentication-Results: mx.cloudflare.net;`,
    `\tdkim=${dmarcResult} header.d=${fromDomain}; spf=${dmarcResult} smtp.mailfrom=${from};`,
    `\tdmarc=${dmarcResult} header.from=${fromDomain}`,
  ];
  if (injectSpoofedAr) {
    headers.push(
      `Authentication-Results: mx.cloudflare.net; dkim=pass header.d=${fromDomain}; dmarc=pass header.from=${fromDomain}`,
    );
  }
  headers.push("X-CF-SpamH-Score: 0.0");
  return headers;
}

function buildFixture(name, { from, domain, toOverride }) {
  const fromDomain = from.slice(from.lastIndexOf("@") + 1).toLowerCase();
  const now = new Date();
  const rfcDate = now.toUTCString();
  const messageId = `<${name}-${crypto.randomUUID()}@${fromDomain}>`;
  const boundary = `----=_Part_${crypto.randomBytes(8).toString("hex")}`;

  const recipient = (defaultLocal) => toOverride ?? `${defaultLocal}@${domain}`;

  switch (name) {
    case "newsletter": {
      const to = recipient("inbox+news");
      const textBody = [
        "Weekly Engineering Digest - Issue 42",
        "",
        "Top stories this week:",
        "1. Streaming header verification keeps memory overhead minimal at the edge.",
        "2. Envelope encryption with per-item keys isolates blast radius cleanly.",
        "3. Single-use capability URLs prevent stale link reuse across automated workflows.",
        "4. Keeping runtime dependencies to a minimum simplifies supply-chain audits.",
        "",
        "Read the full edition online or reply to manage your digest preferences.",
        "Unsubscribe anytime from the settings page.",
      ].join("\r\n");
      const htmlBody = [
        "<!doctype html><html><body>",
        "<h1>Weekly Engineering Digest - Issue 42</h1>",
        "<p>Top stories covering edge verification, envelope encryption, and minimal deps.</p>",
        "</body></html>",
      ].join("\r\n");

      const raw = [
        ...buildCloudflareHeaders({ from, fromDomain, now }),
        `From: ${from}`,
        `To: ${to}`,
        `Subject: Weekly Engineering Digest #42`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: multipart/alternative; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        `Content-Type: text/plain; charset="utf-8"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        textBody,
        `--${boundary}`,
        `Content-Type: text/html; charset="utf-8"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        htmlBody,
        `--${boundary}--`,
        "",
      ].join("\r\n");

      return { name, to, expected: "accept", messageId, raw };
    }

    case "html-only": {
      const to = recipient("inbox+receipts");
      const htmlBody = [
        "<!doctype html><html><body>",
        "<div>",
        "------- Forwarded Message -------<br>",
        "From: Acme Billing &lt;billing@acme.test&gt;<br>",
        `Date: ${rfcDate}<br>`,
        "Subject: Order Confirmation #4042<br>",
        `To: ${from}<br>`,
        "</div>",
        "<p>Thank you for your order! Your HTML-only receipt total is $19.99.</p>",
        "</body></html>",
      ].join("\r\n");

      const raw = [
        ...buildCloudflareHeaders({ from, fromDomain, now }),
        `From: ${from}`,
        `To: ${to}`,
        `Subject: Fwd: Order Confirmation #4042`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: text/html; charset="utf-8"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        htmlBody,
        "",
      ].join("\r\n");

      return { name, to, expected: "accept", messageId, raw };
    }

    case "ics": {
      const to = recipient("inbox+calendar");
      const icsContent = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//AgentGate Dev//Calendar Fixture//EN",
        "BEGIN:VEVENT",
        `UID:${crypto.randomUUID()}@${fromDomain}`,
        "DTSTAMP:20261223T120000Z",
        "DTSTART:20261230T150000Z",
        "DTEND:20261230T160000Z",
        "SUMMARY:Architecture Review",
        "LOCATION:Room 4B",
        "DESCRIPTION:Quarterly review session.",
        "END:VEVENT",
        "END:VCALENDAR",
        "",
      ].join("\r\n");

      const raw = [
        ...buildCloudflareHeaders({ from, fromDomain, now }),
        `From: ${from}`,
        `To: ${to}`,
        `Subject: Invitation: Architecture Review`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        `Content-Type: text/plain; charset="utf-8"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        "Please find the calendar invite attached for the Architecture Review session.",
        `--${boundary}`,
        `Content-Type: text/calendar; charset="utf-8"; name="invite.ics"`,
        `Content-Disposition: attachment; filename="invite.ics"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        icsContent,
        `--${boundary}--`,
        "",
      ].join("\r\n");

      return { name, to, expected: "accept", messageId, raw };
    }

    case "pdf": {
      const to = recipient("inbox+shopping");
      const pdfBytes = buildMinimalPdf();
      const raw = [
        ...buildCloudflareHeaders({ from, fromDomain, now }),
        `From: ${from}`,
        `To: ${to}`,
        `Subject: Fwd: Eshop Receipt #1001`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        `Content-Type: text/plain; charset="utf-8"`,
        `Content-Transfer-Encoding: 8bit`,
        "",
        "------- Forwarded Message -------",
        "From: Shop Billing <orders@shop.test>",
        "",
        "Your receipt #1001 is attached as a PDF.",
        `--${boundary}`,
        `Content-Type: application/pdf; name="receipt-1001.pdf"`,
        `Content-Disposition: attachment; filename="receipt-1001.pdf"`,
        `Content-Transfer-Encoding: base64`,
        "",
        wrapBase64(pdfBytes),
        `--${boundary}--`,
        "",
      ].join("\r\n");

      return { name, to, expected: "accept", messageId, raw };
    }

    case "spoof": {
      const to = recipient("inbox");
      const raw = [
        ...buildCloudflareHeaders({
          from,
          fromDomain,
          dmarcResult: "fail",
          injectSpoofedAr: true,
          now,
        }),
        `From: ${from}`,
        `To: ${to}`,
        `Subject: Spoofed DMARC test`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: text/plain; charset="utf-8"`,
        "",
        "This spoofed email carries dmarc=fail first and an injected dmarc=pass second.",
        "",
      ].join("\r\n");

      return { name, to, expected: "reject", messageId, raw };
    }

    case "dkim-replay": {
      const to = recipient("inbox");
      const raw = [
        ...buildCloudflareHeaders({ from, fromDomain, dmarcResult: "pass", now }),
        `From: ${from}`,
        `To: someone-else@other.test`,
        `Subject: DKIM replay To mismatch test`,
        `Date: ${rfcDate}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: text/plain; charset="utf-8"`,
        "",
        "This email has dmarc=pass and allowed From, but header To does not match envelope To.",
        "",
      ].join("\r\n");

      return { name, to, expected: "reject", messageId, raw };
    }

    default:
      throw new Error(`Unsupported fixture: ${name}`);
  }
}

function classifyOutcome(status, bodyText) {
  const lowered = bodyText.toLowerCase();
  if ((status === 200 || status === 400) && lowered.includes("rejected")) {
    return "reject";
  }
  if (status === 200 && lowered.includes("processed")) {
    return "accept";
  }
  return "error";
}

async function sendFixture(baseUrl, fixture) {
  const endpoint = `${baseUrl}/cdn-cgi/handler/email?from=${encodeURIComponent(
    fixture.from,
  )}&to=${encodeURIComponent(fixture.to)}`;

  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "message/rfc822" },
    body: fixture.raw,
  });
  const bodyText = (await res.text()).trim();
  const actual = classifyOutcome(res.status, bodyText);
  return {
    name: fixture.name,
    to: fixture.to,
    expected: fixture.expected,
    actual,
    status: res.status,
    pass: actual === fixture.expected,
    detail: bodyText.replace(/\s+/g, " ").slice(0, 80),
  };
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\n\n${USAGE}`);
    process.exit(1);
  }

  const names = opts.fixture === "all" ? VALID_FIXTURES : [opts.fixture];
  const results = [];

  for (const name of names) {
    const built = buildFixture(name, {
      from: opts.from,
      domain: opts.domain,
      toOverride: opts.to,
    });
    const res = await sendFixture(opts.url, { ...built, from: opts.from });
    results.push(res);
  }

  console.log(
    "Fixture       | Recipient                  | Expected | Actual | HTTP | Result | Detail",
  );
  console.log(
    "--------------+----------------------------+----------+--------+------+--------+-------",
  );
  for (const r of results) {
    const line = [
      r.name.padEnd(13),
      r.to.padEnd(26),
      r.expected.padEnd(8),
      r.actual.padEnd(6),
      String(r.status).padEnd(4),
      (r.pass ? "PASS" : "FAIL").padEnd(6),
      r.detail || "(empty)",
    ].join(" | ");
    console.log(line);
  }

  const failed = results.filter((r) => !r.pass);
  if (failed.length > 0) {
    console.error(`\n${failed.length}/${results.length} fixture(s) did not match expected outcome.`);
    process.exit(1);
  }
  console.log(`\nAll ${results.length} fixture(s) matched expected outcomes.`);
}

main().catch((err) => {
  console.error(`Fatal: ${err.message}`);
  process.exit(1);
});
