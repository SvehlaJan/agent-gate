import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LIMITS } from "../src/config";
import {
  fromBase64Url,
  generateUuidV7,
  importAesKey,
  openVaultBody,
  openVaultSummary,
  sealInboxBody,
  signSessionToken,
  toBase64Url,
} from "../src/crypto";
import { handleEmail } from "../src/email";
import type { GateDO } from "../src/gate-do";
import worker from "../src/index";
import { handleMcp } from "../src/mcp";
import type {
  Env,
  ItemContent,
  ItemMetadata,
  SealedPayload,
} from "../src/types";

const typedEnv = env as Env;
const encoder = new TextEncoder();
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";
const VALID_SETUP_TOKEN = "setup-token-0123456789abcdef";
const ALPHA_TOKEN = "test-token-alpha-0000000000000000";

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

function makeEnv(): Env {
  return {
    ...typedEnv,
    AI: undefined,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    SETUP_TOKEN: VALID_SETUP_TOKEN,
    NOTIFY_ON_ERRORS: "false",
  };
}

function buildVaultMultipartEmail(opts: {
  to: string;
  subject: string;
  text: string;
  pdfBytes: Uint8Array;
  pdfFilename: string;
}): Uint8Array {
  const boundary = "----agentgate-e2e-boundary";
  const pdfB64 = btoa(String.fromCharCode(...opts.pdfBytes));
  const raw = [
    `ARC-Authentication-Results: i=1; mx.cloudflare.net; dmarc=pass header.from=example.com`,
    `Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.com`,
    `From: owner@example.com`,
    `To: ${opts.to}`,
    `Subject: ${opts.subject}`,
    `Date: Tue, 01 Dec 2026 09:00:00 +0000`,
    `Message-ID: <e2e-${Date.now()}@example.com>`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset="utf-8"`,
    ``,
    opts.text,
    `--${boundary}`,
    `Content-Type: application/pdf; name="${opts.pdfFilename}"`,
    `Content-Disposition: attachment; filename="${opts.pdfFilename}"`,
    `Content-Transfer-Encoding: base64`,
    ``,
    pdfB64,
    `--${boundary}--`,
    ``,
  ].join("\r\n");
  return encoder.encode(raw);
}

function makeMockEmailMessage(to: string, rawBytes: Uint8Array) {
  let rejected: string | null = null;
  const message = {
    from: "owner@example.com",
    to,
    rawSize: rawBytes.byteLength,
    raw: new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(rawBytes);
        c.close();
      },
    }),
    headers: new Headers(),
    setReject(reason: string) {
      rejected = reason;
    },
    async forward() {},
    async reply() {},
  } as unknown as ForwardableEmailMessage;
  return { message, getRejected: () => rejected };
}

async function resetGateDo(): Promise<void> {
  const stub = typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
  await runInDurableObject(stub, async (instance, state) => {
    state.storage.sql.exec("DELETE FROM items");
    state.storage.sql.exec("DELETE FROM item_bodies");
    state.storage.sql.exec("DELETE FROM access_requests");
    state.storage.sql.exec("DELETE FROM config");
    const priv = instance as unknown as {
      releases: Map<string, { cancelKeepalive: () => void; items: Array<{ itemKeyRaw: Uint8Array | null }> }>;
      downloadTokens: Map<string, { cancelKeepalive: () => void; itemKey: Uint8Array | null }>;
      waiters: Map<string, Set<() => void>>;
      requestCreations: Map<string, number[]>;
      authFailures: Map<string, unknown>;
    };
    for (const [, r] of priv.releases) {
      for (const it of r.items) it.itemKeyRaw?.fill(0);
      r.cancelKeepalive();
    }
    priv.releases.clear();
    for (const [, d] of priv.downloadTokens) {
      d.itemKey?.fill(0);
      d.cancelKeepalive();
    }
    priv.downloadTokens.clear();
    priv.waiters.clear();
    priv.requestCreations.clear();
    priv.authFailures.clear();
  });
}

describe("Web /approve UI, API guards, and full Phase 2 E2E flow", () => {
  beforeEach(async () => {
    await resetGateDo();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("serves static /approve shell without leaking anything and enforces auth + mutating guards", async () => {
    const testEnv = makeEnv();

    const shellRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/approve/does-not-exist`),
      testEnv,
      makeCtx(),
    );
    expect(shellRes.status).toBe(200);
    expect(shellRes.headers.get("Content-Security-Policy")).toContain("default-src 'self'");
    expect(shellRes.headers.get("Cache-Control")).toBe("no-store");
    const html = await shellRes.text();
    expect(html).not.toMatch(/<style[\s>]/i);
    expect(html).not.toContain("does-not-exist");
    expect(html).toContain("/assets/anonymizer.js");
    expect(html).toContain('<textarea id="extra-terms-input"');
    expect(html).toContain('value="gate" readonly');
    expect(html).toContain('autocomplete="current-password"');
    expect(html).toContain('id="hidden-selected-badge"');

    // Verify /assets/approve.js guards vault state init against showAllToggle resets
    const approveJsRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/assets/approve.js`),
      testEnv,
      makeCtx(),
    );
    expect(approveJsRes.status).toBe(200);
    const approveJs = await approveJsRes.text();
    expect(approveJs).toContain("if (!vaultStateInitialized)");
    expect(approveJs).toContain("vaultStateInitialized = false");

    // Unauthenticated API calls -> 401
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/approve/abc`),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/items/abc/body`),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);

    // Expired/tampered token -> 401
    const expired = await signSessionToken(testEnv.SESSION_SECRET, Date.now() - 1000);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/approve/abc`, {
            headers: { Authorization: `Bearer ${expired}` },
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(401);

    // Mutating guards on POST /api/approve/:id
    const validSess = await signSessionToken(testEnv.SESSION_SECRET, Date.now() + 60_000);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/approve/abc`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: "https://evil.example",
              Authorization: `Bearer ${validSess}`,
            },
            body: JSON.stringify({ decision: "deny" }),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/approve/abc`, {
            method: "POST",
            headers: {
              "Content-Type": "text/plain",
              Authorization: `Bearer ${validSess}`,
            },
            body: "{}",
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(415);

    // Invalid requestId format rejected with 404 without logging untrusted text.
    const logged: string[] = [];
    const logSpy = vi.spyOn(console, "log").mockImplementation((m: unknown) => {
      logged.push(String(m));
    });
    const badReqIdRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/bad%20id-sentinel`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
          Authorization: `Bearer ${validSess}`,
        },
        body: JSON.stringify({ decision: "deny" }),
      }),
      testEnv,
      makeCtx(),
    );
    const shortReqIdRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/short`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
          Authorization: `Bearer ${validSess}`,
        },
        body: JSON.stringify({ decision: "deny" }),
      }),
      testEnv,
      makeCtx(),
    );
    logSpy.mockRestore();
    expect(badReqIdRes.status).toBe(404);
    expect(shortReqIdRes.status).toBe(404);
    expect(logged.join("\n")).not.toContain("bad id-sentinel");

    // /api/items/:id/body rejects inbox items with 404.
    const inboxId = generateUuidV7();
    const inboxKey = await importAesKey(new Uint8Array(32), ["encrypt"]);
    const stub = typedEnv.GATE_DO.get(
      typedEnv.GATE_DO.idFromName("gate"),
    ) as DurableObjectStub<GateDO>;
    await stub.putItem({
      id: inboxId,
      collection: "inbox",
      tags: ["news"],
      metadata: {
        from: "owner@example.com",
        forwarded_from: null,
        subject: "Inbox",
        date: new Date().toISOString(),
        attachments: [],
      },
      summary: null,
      messageIdHmac: `hmac-${inboxId}`,
      attachmentCount: 0,
      createdAt: Date.now(),
      body: await sealInboxBody(inboxKey, inboxId, JSON.stringify({ text: "hi" })),
    });
    const inboxBodyRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${inboxId}/body`, {
        headers: { Authorization: `Bearer ${validSess}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(inboxBodyRes.status).toBe(404);
  });

  it("runs complete Phase 2/5C E2E: setup -> vault PDF email -> vault_request(raw:true) -> unlock -> preview -> approve -> access_result -> single-use /d/:token", async () => {
    const testEnv = makeEnv();

    // 1. Setup via POST /api/setup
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

    const setupRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
        },
        body: JSON.stringify({
          setupToken: VALID_SETUP_TOKEN,
          public_key_jwk: {
            kty: "RSA",
            alg: "RSA-OAEP-256",
            n: pubJwk.n,
            e: pubJwk.e,
          },
          kdf_params_json: {
            v: 1,
            alg: "PBKDF2-SHA256",
            salt: toBase64Url(salt),
            iterations: LIMITS.PBKDF2_ITERATIONS,
          },
          authKey: toBase64Url(authKey),
          wrapped_private_key_json: {
            v: 1,
            alg: "A256GCM",
            format: "pkcs8",
            iv: toBase64Url(iv),
            wrappedKey: toBase64Url(wrappedPriv),
          },
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(setupRes.status).toBe(200);

    // 2. Ingest a real vault email with a PDF invoice
    const pdfBytes = encoder.encode("%PDF-1.7\nE2E Secret Invoice 2026\n%%EOF");
    const rawEmail = buildVaultMultipartEmail({
      to: "vault+tax+invoice@example.com",
      subject: "Annual Tax Invoice",
      text: "---------- Forwarded message ---------\nFrom: Tax Office <tax@gov.example>\n\nPlease find your invoice attached.",
      pdfBytes,
      pdfFilename: "tax-2026.pdf",
    });
    const emailMsg = makeMockEmailMessage("vault+tax+invoice@example.com", rawEmail);
    await handleEmail(emailMsg.message, testEnv, makeCtx());
    expect(emailMsg.getRejected()).toBeNull();

    // 3. Agent calls vault_request (mocked Telegram)
    let telegramPingText = "";
    const tgFetch = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { text?: string };
      telegramPingText = parsed.text ?? "";
      return new Response(JSON.stringify({ ok: true, result: { message_id: 7 } }), {
        status: 200,
      });
    }) as unknown as typeof fetch;

    const reqRes = await handleMcp(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ALPHA_TOKEN}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "vault_request",
            arguments: {
              reason: "Prepare annual tax return",
              tags: ["tax"],
              raw: true,
              wait_seconds: 0,
            },
          },
        }),
      }),
      testEnv,
      makeCtx(),
      "e2e-req",
      { fetchFn: tgFetch },
    );
    const reqPayload = JSON.parse(
      ((await reqRes.json()) as { result: { content: Array<{ text: string }> } }).result
        .content[0].text,
    ) as { status: string; request_id: string };
    expect(reqPayload.status).toBe("pending");
    expect(telegramPingText).toContain("[RAW]");
    expect(telegramPingText).toContain(`/approve/${reqPayload.request_id}`);
    expect(telegramPingText).not.toContain("Prepare annual tax return");

    // 4. Browser fetches /api/auth/kdf and unlocks via /api/auth/verify
    const kdfRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/kdf`),
      testEnv,
      makeCtx(),
    );
    expect(kdfRes.status).toBe(200);

    const verifyRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
        },
        body: JSON.stringify({ authKey: toBase64Url(authKey) }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(verifyRes.status).toBe(200);
    const { sessionToken } = (await verifyRes.json()) as { sessionToken: string };

    // 5. Fetch approve context and decrypt summary client-side
    const approveGetRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${reqPayload.request_id}`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(approveGetRes.status).toBe(200);
    const approveCtx = (await approveGetRes.json()) as {
      agentId: string;
      reason: string;
      tags: string[];
      items: Array<{
        id: string;
        tags: string[];
        wrappedKey: string;
        summary: SealedPayload;
      }>;
    };
    expect(approveCtx.agentId).toBe("agent-alpha");
    expect(approveCtx.reason).toBe("Prepare annual tax return");
    expect(approveCtx.items).toHaveLength(1);

    const item = approveCtx.items[0];
    const itemKeyRaw = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        kp.privateKey,
        fromBase64Url(item.wrappedKey),
      ),
    );
    const itemAes = await importAesKey(itemKeyRaw, ["decrypt"]);
    const summary = JSON.parse(
      await openVaultSummary(itemAes, item.id, {
        v: 1,
        alg: "RSA-OAEP-256+A256GCM",
        wrappedKey: item.wrappedKey,
        summary: item.summary,
      }),
    ) as ItemMetadata;
    expect(summary.subject).toBe("Annual Tax Invoice");

    // 6. Preview body via GET /api/items/:id/body
    const previewRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/items/${item.id}/body`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      }),
      testEnv,
      makeCtx(),
    );
    expect(previewRes.status).toBe(200);
    const previewEnv = (await previewRes.json()) as {
      wrappedKey: string;
      body: SealedPayload;
    };
    const previewContent = JSON.parse(
      await openVaultBody(itemAes, item.id, {
        v: 1,
        alg: "RSA-OAEP-256+A256GCM",
        body: previewEnv.body,
      }),
    ) as ItemContent;
    expect(previewContent.text).toContain("Please find your invoice attached.");

    // 7. Submit approval with Item Key
    const approvePostRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/approve/${reqPayload.request_id}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
          Authorization: `Bearer ${sessionToken}`,
        },
        body: JSON.stringify({
          decision: "approve",
          releaseMode: "raw",
          items: [{ id: item.id, itemKey: toBase64Url(itemKeyRaw) }],
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(approvePostRes.status).toBe(200);

    // 8. Agent calls access_result and downloads PDF once via /d/:token
    const resultRes = await handleMcp(
      new Request(`${PUBLIC_ORIGIN}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${ALPHA_TOKEN}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "access_result",
            arguments: { request_id: reqPayload.request_id, wait_seconds: 0 },
          },
        }),
      }),
      testEnv,
      makeCtx(),
      "e2e-res",
    );
    const resultPayload = JSON.parse(
      ((await resultRes.json()) as { result: { content: Array<{ text: string }> } }).result
        .content[0].text,
    ) as {
      status: string;
      kind: string;
      release_mode: string;
      items: Array<{
        markdown: string;
        attachments: Array<{ download_url: string; single_use: boolean }>;
      }>;
    };
    expect(resultPayload.status).toBe("approved");
    expect(resultPayload.kind).toBe("vault");
    expect(resultPayload.release_mode).toBe("raw");
    expect(resultPayload.items[0].markdown).toContain("Please find your invoice attached.");
    const downloadUrl = resultPayload.items[0].attachments[0].download_url;
    expect(resultPayload.items[0].attachments[0].single_use).toBe(true);

    // First GET -> 200 valid PDF with sandbox CSP & no-store
    const dl1 = await worker.fetch(new Request(downloadUrl), testEnv, makeCtx());
    expect(dl1.status).toBe(200);
    expect(dl1.headers.get("Content-Type")).toBe("application/pdf");
    expect(dl1.headers.get("Cache-Control")).toBe("no-store");
    expect(dl1.headers.get("Content-Security-Policy")).toBe("default-src 'none'; sandbox");
    expect(new Uint8Array(await dl1.arrayBuffer())).toEqual(pdfBytes);

    // Second GET -> 404 (burned atomically)
    const dl2 = await worker.fetch(new Request(downloadUrl), testEnv, makeCtx());
    expect(dl2.status).toBe(404);
  });
});
