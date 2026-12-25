import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { LIMITS } from "../src/config";
import { toBase64Url } from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import worker from "../src/index";
import type { Env } from "../src/types";

const typedEnv = env as Env;
const VALID_SETUP_TOKEN = "setup-token-0123456789abcdef";
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";

function makeCtx(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...typedEnv,
    PUBLIC_BASE_URL: PUBLIC_ORIGIN,
    SETUP_TOKEN: VALID_SETUP_TOKEN,
    ...overrides,
  };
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
    (instance as unknown as { authFailures: Map<string, unknown> }).authFailures.clear();
  });
}

async function makeSetupBody(setupToken: string = VALID_SETUP_TOKEN) {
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
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const authKey = new Uint8Array(32);
  crypto.getRandomValues(authKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const wrappedKey = new Uint8Array(64);
  crypto.getRandomValues(wrappedKey);

  return {
    kp,
    authKeyB64: toBase64Url(authKey),
    body: {
      setupToken,
      public_key_jwk: {
        kty: "RSA",
        alg: "RSA-OAEP-256",
        n: fullPub.n,
        e: fullPub.e,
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
        wrappedKey: toBase64Url(wrappedKey),
      },
    },
  };
}

describe("Web assets, /setup, and /api/auth/*", () => {
  beforeEach(async () => {
    await resetGateDo();
  });

  it("serves Worker /assets/* with no-store, nosniff, and zero forbidden browser sinks", async () => {
    const testEnv = makeEnv();
    for (const [path, ct] of [
      ["/assets/app.css", "text/css"],
      ["/assets/crypto.js", "application/javascript"],
      ["/assets/setup.js", "application/javascript"],
      ["/assets/approve.js", "application/javascript"],
      ["/assets/items.js", "application/javascript"],
    ] as const) {
      const res = await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}${path}`),
        testEnv,
        makeCtx(),
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(res.headers.get("Content-Type")).toContain(ct);
      const text = await res.text();
      if (path.endsWith(".js")) {
        expect(text).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|DOMParser/);
        expect(text).not.toMatch(/localStorage|sessionStorage|document\.cookie/);
      }
    }
  });

  it("enforces /setup fail-closed (503 missing/short token), strict CSP, form layout, and 403 after completion", async () => {
    // Missing SETUP_TOKEN -> 503
    const rMissing = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/setup`),
      makeEnv({ SETUP_TOKEN: undefined }),
      makeCtx(),
    );
    expect(rMissing.status).toBe(503);

    // Short SETUP_TOKEN -> 503
    const rShort = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/setup`),
      makeEnv({ SETUP_TOKEN: "too-short" }),
      makeCtx(),
    );
    expect(rShort.status).toBe(503);

    // Valid SETUP_TOKEN -> 200 with strict CSP and proper form structure
    const rOk = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/setup`),
      makeEnv(),
      makeCtx(),
    );
    expect(rOk.status).toBe(200);
    expect(rOk.headers.get("Content-Security-Policy")).toBe(
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    );
    expect(rOk.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(rOk.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(rOk.headers.get("Cache-Control")).toBe("no-store");
    expect(rOk.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

    const html = await rOk.text();
    expect(html).not.toMatch(/<style[\s>]/i);
    // All <script> tags must have src= (no inline scripts).
    const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
    expect(scriptTags.length).toBeGreaterThan(0);
    for (const tag of scriptTags) {
      expect(tag).toMatch(/\bsrc="/i);
    }
    // SETUP_TOKEN input must sit OUTSIDE <form> and have data-1p-ignore + autocomplete="off".
    const formStart = html.indexOf("<form");
    const tokenPos = html.indexOf('id="setup-token"');
    expect(tokenPos).toBeGreaterThan(-1);
    expect(tokenPos).toBeLessThan(formStart);
    expect(html).toContain('data-1p-ignore');
    expect(html).toContain('value="gate" readonly');
    expect(html).toContain('autocomplete="new-password"');

    // Complete setup via POST /api/setup.
    const { body } = await makeSetupBody();
    const postRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: PUBLIC_ORIGIN,
        },
        body: JSON.stringify(body),
      }),
      makeEnv(),
      makeCtx(),
    );
    expect(postRes.status).toBe(200);

    // Even AFTER deleting SETUP_TOKEN, /setup MUST return 403 (not 503).
    const afterDelete = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/setup`),
      makeEnv({ SETUP_TOKEN: undefined }),
      makeCtx(),
    );
    expect(afterDelete.status).toBe(403);

    const dupPost = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }),
      makeEnv(),
      makeCtx(),
    );
    expect(dupPost.status).toBe(403);
  });

  it("validates Origin, Content-Type, 64KB cap, setup JWK/KDF, and rate-limits /api/setup", async () => {
    const testEnv = makeEnv();
    const { body } = await makeSetupBody();

    // Bad Origin -> 403
    const badOrigin = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil.example",
        },
        body: JSON.stringify(body),
      }),
      testEnv,
      makeCtx(),
    );
    expect(badOrigin.status).toBe(403);

    // Non-JSON Content-Type -> 415
    const badCt = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: JSON.stringify(body),
      }),
      testEnv,
      makeCtx(),
    );
    expect(badCt.status).toBe(415);

    // Chunked > 64 KB -> 413
    const bigStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(LIMITS.MAX_HTTP_BODY_BYTES + 10));
        c.close();
      },
    });
    const tooLarge = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: bigStream,
      }),
      testEnv,
      makeCtx(),
    );
    expect(tooLarge.status).toBe(413);

    // Private JWK field rejected (400)
    const privJwk = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...body,
          public_key_jwk: { ...body.public_key_jwk, d: "AAAA" },
        }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(privJwk.status).toBe(400);

    // Rate-limit wrong setupToken (10 failures -> 429)
    for (let i = 0; i < LIMITS.AUTH_FAILURE_LIMIT; i++) {
      const r = await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/setup`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "CF-Connecting-IP": "203.0.113.5",
          },
          body: JSON.stringify({ ...body, setupToken: "wrong-token-12345678" }),
        }),
        testEnv,
        makeCtx(),
      );
      expect(r.status).toBe(401);
    }
    const locked = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "203.0.113.5",
        },
        body: JSON.stringify(body),
      }),
      testEnv,
      makeCtx(),
    );
    expect(locked.status).toBe(429);
  });

  it("supports /api/auth/kdf and /api/auth/verify with IPv4 and :: -expanded IPv6 /64 rate limiting", async () => {
    const testEnv = makeEnv();
    // Before setup -> 503
    expect(
      (await worker.fetch(new Request(`${PUBLIC_ORIGIN}/api/auth/kdf`), testEnv, makeCtx())).status,
    ).toBe(503);

    const { body, authKeyB64 } = await makeSetupBody();
    expect(
      (
        await worker.fetch(
          new Request(`${PUBLIC_ORIGIN}/api/setup`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          }),
          testEnv,
          makeCtx(),
        )
      ).status,
    ).toBe(200);

    const kdfRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/kdf`),
      testEnv,
      makeCtx(),
    );
    expect(kdfRes.status).toBe(200);
    expect(await kdfRes.json()).toEqual(body.kdf_params_json);

    // Valid authKey -> sessionToken + wrapped_private_key_json
    const okRes = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: JSON.stringify({ authKey: authKeyB64 }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as {
      sessionToken: string;
      wrapped_private_key_json: unknown;
    };
    expect(typeof okJson.sessionToken).toBe("string");
    expect(okJson.wrapped_private_key_json).toEqual(body.wrapped_private_key_json);

    // IPv6 /64 sharing: 2001:db8::1 and 2001:0db8:0000:0000::99 map to SAME bucket, ignoring spoofed X-Forwarded-For!
    for (let i = 0; i < LIMITS.AUTH_FAILURE_LIMIT; i++) {
      const ip = i % 2 === 0 ? "2001:db8::1" : "2001:0db8:0000:0000::99";
      const r = await worker.fetch(
        new Request(`${PUBLIC_ORIGIN}/api/auth/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "CF-Connecting-IP": ip,
            "X-Forwarded-For": `10.0.0.${i}`,
          },
          body: JSON.stringify({ authKey: toBase64Url(new Uint8Array(32)) }),
        }),
        testEnv,
        makeCtx(),
      );
      expect(r.status).toBe(401);
    }
    const lockedV6 = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "2001:db8::ffff",
          "X-Forwarded-For": "10.9.9.9",
        },
        body: JSON.stringify({ authKey: authKeyB64 }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(lockedV6.status).toBe(429);

    // Different /64 prefix is unaffected.
    const otherV6 = await worker.fetch(
      new Request(`${PUBLIC_ORIGIN}/api/auth/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "2001:db8:0:1::1",
        },
        body: JSON.stringify({ authKey: authKeyB64 }),
      }),
      testEnv,
      makeCtx(),
    );
    expect(otherV6.status).toBe(200);
  });
});
