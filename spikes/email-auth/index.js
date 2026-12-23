// Spike: log the header layout Cloudflare Email Routing gives an Email Worker, then reject.
// Logs header names, Authentication-Results values and domains only (no bodies, no full addresses).
// Second log line: postal-mime parse stats (counts/sizes only) to measure Free-plan CPU headroom;
// read $workers.cpuTimeMs / outcome ("exceededCpu") for the invocation in Workers Logs.
import PostalMime from "postal-mime";

const domainOf = (s) => (s.match(/@([A-Za-z0-9.-]+)/) || [])[1] || null;

function headerBlock(bytes) {
  for (let i = 0; i < bytes.length - 1; i++) {
    if (bytes[i] === 10 && bytes[i + 1] === 10) return i;
    if (bytes[i] === 10 && bytes[i + 1] === 13 && bytes[i + 2] === 10) return i;
  }
  return bytes.length;
}

function unfold(head) {
  const fields = [];
  for (const line of head.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && fields.length) fields[fields.length - 1] += " " + line.trim();
    else if (line) fields.push(line);
  }
  return fields;
}

export default {
  async email(message, env, ctx) {
    const bytes = new Uint8Array(await new Response(message.raw).arrayBuffer());
    const fields = unfold(new TextDecoder().decode(bytes.subarray(0, headerBlock(bytes))));
    const named = (re) => fields.filter((f) => re.test(f));
    const ar = named(/^authentication-results:/i);
    const from = named(/^from:/i);

    console.log(JSON.stringify({
      spike: "email-auth",
      rawSize: message.rawSize,
      bytesRead: bytes.length,
      envelopeFromDomain: domainOf(message.from),
      headerOrder: fields.map((f) => f.slice(0, f.indexOf(":")).toLowerCase()),
      authResultsCount: ar.length,
      authResultsFirst: ar[0] ? ar[0].slice(0, 800) : null,
      authResultsRest: ar.slice(1).map((f) => f.slice(0, 300)),
      arcAuthResults: named(/^arc-authentication-results:/i).map((f) => f.slice(0, 300)),
      headersGetJoined: (message.headers.get("authentication-results") || "").slice(0, 800) || null,
      fromHeaderCount: from.length,
      fromHeaderDomains: from.map(domainOf),
    }));

    try {
      const email = await PostalMime.parse(bytes, { maxNestingDepth: 20, maxPartCount: 50, maxHeadersSize: 524288 });
      console.log(JSON.stringify({
        spike: "email-parse",
        rawSize: message.rawSize,
        textBytes: email.text ? email.text.length : 0,
        htmlBytes: email.html ? email.html.length : 0,
        attachments: email.attachments.map((a) => ({ type: a.mimeType, disposition: a.disposition, size: a.content.byteLength })),
      }));
    } catch (e) {
      console.log(JSON.stringify({ spike: "email-parse", error: e.code || e.name }));
    }

    // Permanent 5xx: the sender sees this text, which tells the spoof tests the Worker ran.
    message.setReject("agent-gate spike: headers logged, message not stored");
  },
};
