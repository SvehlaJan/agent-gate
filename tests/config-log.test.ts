import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LIMITS, parseConfig } from "../src/config";
import {
  computeIpTag,
  generateTraceId,
  logEvent,
  normalizeClientIp,
  sanitizeHeaderNames,
} from "../src/log";
import type { Env } from "../src/types";

function baseEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...(env as unknown as Env),
    ...overrides,
  };
}

describe("LIMITS", () => {
  it("matches docs/ARCHITECTURE.md §13 constants", () => {
    expect(LIMITS.HEADER_BYTES).toBe(64 * 1024);
    expect(LIMITS.MAX_RAW_CONTENT_BYTES).toBe(2 * 1024 * 1024);
    expect(LIMITS.MAX_CONTENT_BYTES).toBe(4 * 1024 * 1024);
    expect(LIMITS.MAX_RELEASE_TEXT_BYTES).toBe(4 * 1024 * 1024);
    expect(LIMITS.MAX_ATTACHMENT_BYTES).toBe(10 * 1024 * 1024);
    expect(LIMITS.INLINE_ATTACHMENT_BYTES).toBe(128 * 1024);
    expect(LIMITS.DROP_CID_IMAGE_BYTES).toBe(50 * 1024);
    expect(LIMITS.MAX_SUBJECT_CHARS).toBe(500);
    expect(LIMITS.MAX_FILENAME_CHARS).toBe(255);
    expect(LIMITS.MAX_ATTACHMENTS).toBe(50);
    expect(LIMITS.MAX_TAGS).toBe(5);
    expect(LIMITS.MAX_REASON_CHARS).toBe(500);
    expect(LIMITS.MAX_HTTP_BODY_BYTES).toBe(64 * 1024);
    expect(LIMITS.PBKDF2_ITERATIONS).toBe(600_000);
  });
});

describe("parseConfig", () => {
  it("parses valid defaults from wrangler.toml + test bindings", () => {
    const cfg = parseConfig(baseEnv());
    expect(cfg.publicBaseUrl).toBe("http://127.0.0.1:3000");
    expect(cfg.publicOrigin).toBe("http://127.0.0.1:3000");
    expect(cfg.doLocationHint).toBe("weur");
    expect(cfg.maxRawEmailBytes).toBe(15_728_640);
    expect(cfg.notifyOnErrors).toBe(false);
    expect(cfg.logEnabled).toBe(true);
    expect(cfg.telegramApiBase).toBe("https://api.telegram.org");
    expect(cfg.allowedSenders).toEqual(["owner@example.com"]);
    expect(cfg.agentTokens.get("agent-alpha")).toBe(
      "test-token-alpha-0000000000000000",
    );
    expect(cfg.agentTokens.get("agent-beta")).toBe(
      "test-token-beta-0000000000000000",
    );
    expect(cfg.inboxKeyBytes).toBeInstanceOf(Uint8Array);
    expect(cfg.inboxKeyBytes.byteLength).toBe(32);
  });

  it("normalizes trailing slash on PUBLIC_BASE_URL and lowercases ALLOWED_SENDERS", () => {
    const cfg = parseConfig(
      baseEnv({
        PUBLIC_BASE_URL: "https://gate.example.com/",
        ALLOWED_SENDERS: " Owner@Example.COM , backup@example.org ",
        NOTIFY_ON_ERRORS: "true",
        LOG_ENABLED: "false",
      }),
    );
    expect(cfg.publicBaseUrl).toBe("https://gate.example.com");
    expect(cfg.publicOrigin).toBe("https://gate.example.com");
    expect(cfg.allowedSenders).toEqual([
      "owner@example.com",
      "backup@example.org",
    ]);
    expect(cfg.notifyOnErrors).toBe(true);
    expect(cfg.logEnabled).toBe(false);
  });

  it("allows https TELEGRAM_API_BASE and http://127.0.0.1:* overrides", () => {
    expect(
      parseConfig(
        baseEnv({ TELEGRAM_API_BASE: "https://tg.example.com/bot/" }),
      ).telegramApiBase,
    ).toBe("https://tg.example.com/bot");
    expect(
      parseConfig(
        baseEnv({ TELEGRAM_API_BASE: "http://127.0.0.1:9000/telegram/" }),
      ).telegramApiBase,
    ).toBe("http://127.0.0.1:9000/telegram");
  });

  it("rejects non-HTTPS TELEGRAM_API_BASE except http://127.0.0.1:*", () => {
    expect(() =>
      parseConfig(baseEnv({ TELEGRAM_API_BASE: "http://api.telegram.org" })),
    ).toThrow(/TELEGRAM_API_BASE/i);
    expect(() =>
      parseConfig(
        baseEnv({ TELEGRAM_API_BASE: "http://127.0.0.1.evil.example:9000" }),
      ),
    ).toThrow(/TELEGRAM_API_BASE/i);
    expect(() =>
      parseConfig(baseEnv({ TELEGRAM_API_BASE: "http://localhost:9000" })),
    ).toThrow(/TELEGRAM_API_BASE/i);
    expect(() =>
      parseConfig(baseEnv({ TELEGRAM_API_BASE: "ftp://example.com" })),
    ).toThrow(/TELEGRAM_API_BASE/i);
    expect(() =>
      parseConfig(baseEnv({ TELEGRAM_API_BASE: "not-a-url" })),
    ).toThrow(/TELEGRAM_API_BASE/i);
  });

  it("rejects invalid PUBLIC_BASE_URL", () => {
    expect(() =>
      parseConfig(baseEnv({ PUBLIC_BASE_URL: "http://gate.example.com" })),
    ).toThrow(/PUBLIC_BASE_URL/i);
    expect(() =>
      parseConfig(baseEnv({ PUBLIC_BASE_URL: "https://gate.example.com/subpath" })),
    ).toThrow(/PUBLIC_BASE_URL/i);
    expect(() =>
      parseConfig(baseEnv({ PUBLIC_BASE_URL: "https://gate.example.com/a/b/" })),
    ).toThrow(/PUBLIC_BASE_URL/i);
    expect(() =>
      parseConfig(baseEnv({ PUBLIC_BASE_URL: "not-a-url" })),
    ).toThrow(/PUBLIC_BASE_URL/i);
  });

  it("validates DO_LOCATION_HINT against Cloudflare's allowed set", () => {
    for (const valid of ["wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"]) {
      expect(
        parseConfig(baseEnv({ DO_LOCATION_HINT: valid })).doLocationHint,
      ).toBe(valid);
    }
    expect(parseConfig(baseEnv({ DO_LOCATION_HINT: "" })).doLocationHint).toBe(
      "weur",
    );
    expect(() =>
      parseConfig(baseEnv({ DO_LOCATION_HINT: "eu-west-1" })),
    ).toThrow(/DO_LOCATION_HINT/i);
    expect(() =>
      parseConfig(baseEnv({ DO_LOCATION_HINT: "mars" })),
    ).toThrow(/DO_LOCATION_HINT/i);
  });

  it("rejects invalid MAX_RAW_EMAIL_BYTES", () => {
    for (const bad of ["", "0", "-5", "12.5", "15mb", "999999999"]) {
      expect(() =>
        parseConfig(baseEnv({ MAX_RAW_EMAIL_BYTES: bad })),
      ).toThrow(/MAX_RAW_EMAIL_BYTES/i);
    }
  });

  it("rejects invalid INBOX_KEY (not 32 decoded bytes or bad base64)", () => {
    expect(() => parseConfig(baseEnv({ INBOX_KEY: "" }))).toThrow(/INBOX_KEY/i);
    expect(() =>
      parseConfig(baseEnv({ INBOX_KEY: btoa("too-short") })),
    ).toThrow(/INBOX_KEY/i);
    expect(() =>
      parseConfig(baseEnv({ INBOX_KEY: btoa("x".repeat(33)) })),
    ).toThrow(/INBOX_KEY/i);
    expect(() =>
      parseConfig(baseEnv({ INBOX_KEY: "not!valid!base64!!!" })),
    ).toThrow(/INBOX_KEY/i);
  });

  it("rejects malformed AGENT_TOKENS_JSON", () => {
    for (const bad of [
      "",
      "{not json",
      "[]",
      "null",
      "{}",
      '{"agent-a": ""}',
      '{"agent-a": 123}',
      '{"": "tok"}',
      '{"__proto__": "tok"}',
      '{" agent-a": "tok"}',
      '{"agent-a ": "tok"}',
      '{"agent\\na": "tok"}',
      '{"agent\\u0000a": "tok"}',
      '{"agent\\u007fa": "tok"}',
      '{"agent-a": "tok with space"}',
      '{"agent-a": "tok\\t1"}',
      '{"agent-a": "tok\\n1"}',
      '{"agent-a": "shared-token", "agent-b": "shared-token"}',
    ]) {
      expect(() =>
        parseConfig(baseEnv({ AGENT_TOKENS_JSON: bad })),
      ).toThrow(/AGENT_TOKENS_JSON/i);
    }
  });

  it("rejects empty ALLOWED_SENDERS or SESSION_SECRET", () => {
    expect(() => parseConfig(baseEnv({ ALLOWED_SENDERS: " , " }))).toThrow(
      /ALLOWED_SENDERS/i,
    );
    expect(() =>
      parseConfig(baseEnv({ ALLOWED_SENDERS: "not-an-email" })),
    ).toThrow(/ALLOWED_SENDERS/i);
    expect(() => parseConfig(baseEnv({ SESSION_SECRET: "   " }))).toThrow(
      /SESSION_SECRET/i,
    );
    expect(() =>
      parseConfig(baseEnv({ SESSION_SECRET: "a".repeat(LIMITS.MIN_SESSION_SECRET_CHARS - 1) })),
    ).toThrow(/SESSION_SECRET/i);
    expect(
      parseConfig(baseEnv({ SESSION_SECRET: "a".repeat(LIMITS.MIN_SESSION_SECRET_CHARS) }))
        .sessionSecret,
    ).toBe("a".repeat(LIMITS.MIN_SESSION_SECRET_CHARS));
  });
});

describe("generateTraceId", () => {
  it("returns 8 lowercase hex characters and varies between calls", () => {
    const a = generateTraceId();
    const b = generateTraceId();
    expect(a).toMatch(/^[0-9a-f]{8}$/);
    expect(b).toMatch(/^[0-9a-f]{8}$/);
    expect(a).not.toBe(b);
  });
});

describe("sanitizeHeaderNames", () => {
  it("lowercases, strips invalid chars, caps name length at 64, drops empties, and caps at 20 names", () => {
    const input = [
      "Authentication-Results",
      "  X-Custom_Header:val!  ",
      "$$$",
      "ARC-Seal",
      `X-${"a".repeat(100)}`,
      ...Array.from({ length: 25 }, (_, i) => `H-${i}`),
    ];
    const out = sanitizeHeaderNames(input);
    expect(out.length).toBe(20);
    expect(out[0]).toBe("authentication-results");
    expect(out[1]).toBe("x-customheaderval");
    expect(out[2]).toBe("arc-seal");
    expect(out[3].length).toBe(64);
    expect(out[3]).toBe(`x-${"a".repeat(62)}`);
    for (const name of out) {
      expect(name).toMatch(/^[a-z0-9-]+$/);
      expect(name.length).toBeLessThanOrEqual(64);
    }
  });
});

describe("normalizeClientIp & computeIpTag", () => {
  it("normalizes IPv4 and expands IPv6 :: to canonical /64 prefix", () => {
    expect(normalizeClientIp("192.0.2.42")).toBe("192.0.2.42");
    expect(normalizeClientIp(" 203.0.113.1 ")).toBe("203.0.113.1");

    const a = normalizeClientIp("2001:db8::1");
    const b = normalizeClientIp("2001:0db8:0000:0000:abcd:ef01:2345:6789");
    const c = normalizeClientIp("2001:db8:0:1::1");
    expect(a).toBe("2001:0db8:0000:0000::/64");
    expect(b).toBe(a);
    expect(c).toBe("2001:0db8:0000:0001::/64");
    expect(c).not.toBe(a);

    expect(normalizeClientIp("::1")).toBe("0000:0000:0000:0000::/64");
    expect(normalizeClientIp("fe80::1")).toBe("fe80:0000:0000:0000::/64");
    expect(normalizeClientIp("not-an-ip")).toBeNull();

    // IPv4-mapped IPv6 (::ffff:0:0/96) normalizes to canonical dotted-decimal IPv4
    expect(normalizeClientIp("::ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeClientIp("::ffff:c000:0201")).toBe("192.0.2.1");
    expect(normalizeClientIp("0:0:0:0:0:ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeClientIp("::ffff:203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeClientIp("::ffff:203.0.113.5")).not.toBe(
      normalizeClientIp("::ffff:192.0.2.1"),
    );

    // Invalid IPv6 literals must be rejected
    for (const bad of [
      "192.0.2.1::1",
      "2001:db8:192.0.2.1::",
      "2001:db8::1::2",
      "2001:db8::0:0:0:0:0:1",
      ":::",
      "2001:db8:0:0:0:0:1",
      "2001:db8:0:0:0:0:0:0:1",
    ]) {
      expect(normalizeClientIp(bad), `expected ${bad} to be rejected`).toBeNull();
    }
  });

  it("matches ipTag between bare IPv4 and IPv4-mapped IPv6, and separates distinct mapped IPs", async () => {
    const bare = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "192.0.2.1" },
    });
    const mappedDotted = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "::ffff:192.0.2.1" },
    });
    const mappedHex = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "::ffff:c000:0201" },
    });
    const mappedOther = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "::ffff:203.0.113.5" },
    });
    const loopback = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "::1" },
    });

    const tBare = await computeIpTag("secret-1", bare);
    const tMappedDotted = await computeIpTag("secret-1", mappedDotted);
    const tMappedHex = await computeIpTag("secret-1", mappedHex);
    const tMappedOther = await computeIpTag("secret-1", mappedOther);
    const tLoopback = await computeIpTag("secret-1", loopback);

    expect(tBare).toMatch(/^[0-9a-f]{8}$/);
    expect(tMappedDotted).toBe(tBare);
    expect(tMappedHex).toBe(tBare);
    expect(tMappedOther).not.toBe(tBare);
    expect(tLoopback).not.toBe(tBare);
    expect(tLoopback).not.toBe(tMappedOther);
  });

  it("reads strictly from CF-Connecting-IP and ignores X-Forwarded-For", async () => {
    const reqWithoutCf = new Request("https://gate.example.com/api/auth/verify", {
      headers: { "X-Forwarded-For": "198.51.100.10" },
    });
    expect(await computeIpTag("secret-1", reqWithoutCf)).toBeUndefined();

    const reqA = new Request("https://gate.example.com/api/auth/verify", {
      headers: {
        "CF-Connecting-IP": "198.51.100.20",
        "X-Forwarded-For": "10.0.0.1",
      },
    });
    const reqB = new Request("https://gate.example.com/api/auth/verify", {
      headers: {
        "CF-Connecting-IP": "198.51.100.20",
        "X-Forwarded-For": "10.0.0.99",
      },
    });
    const tagA = await computeIpTag("secret-1", reqA);
    const tagB = await computeIpTag("secret-1", reqB);
    expect(tagA).toMatch(/^[0-9a-f]{8}$/);
    expect(tagA).toBe(tagB);

    const tagDiffSecret = await computeIpTag("secret-2", reqA);
    expect(tagDiffSecret).not.toBe(tagA);
  });

  it("produces the same ipTag for two IPv6 addresses in the same /64", async () => {
    const r1 = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "2001:db8:abcd::1" },
    });
    const r2 = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "2001:0db8:abcd:0000:ffff::9" },
    });
    const r3 = new Request("https://gate.example.com/", {
      headers: { "CF-Connecting-IP": "2001:db8:abcd:1::1" },
    });
    const t1 = await computeIpTag("secret-1", r1);
    const t2 = await computeIpTag("secret-1", r2);
    const t3 = await computeIpTag("secret-1", r3);
    expect(t1).toMatch(/^[0-9a-f]{8}$/);
    expect(t1).toBe(t2);
    expect(t3).not.toBe(t1);
  });
});

describe("logEvent", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("emits single-line JSON with only allowlisted §11 keys and drops forbidden fields", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    logEvent(
      { logEnabled: true },
      {
        traceId: "abcd1234",
        event: "email.ingest",
        outcome: "reject",
        errorCode: "non_trace_before_ar",
        agentId: "agent-alpha",
        toolName: "inbox_read",
        itemId: "0190-item",
        requestId: "0190-req",
        collection: "inbox",
        headerNames: ["From", "Authentication-Results", "X-Bad!"],
        itemCount: 2,
        tagCount: 1,
        attachmentCount: 3,
        rawSize: 4096,
        contentBytes: 1024,
        attachmentBytes: 2048,
        parseMs: 12,
        blobMs: 34,
        aiMs: 55,
        scannedCount: 10,
        redactionCount: 4,
        markdownBytes: 2048,
        durationMs: 56,
        status: 400,
        ipTag: "0123abcd",
        // Forbidden fields that must be dropped silently:
        body: "secret email body",
        subject: "Tax return",
        from: "sender@example.com",
        forwarded_from: "bank@example.com",
        filename: "passport.pdf",
        reason: "need your tax return",
        token: "bearer-secret",
        downloadToken: "cap-token",
        itemKey: "raw-key",
        rawIp: "198.51.100.20",
        headerValues: "dmarc=pass",
        storageSecret: "r2-secret",
        piiProfile: "secret-profile",
        pattern: "Jan* Novak*",
        xGateMeta: "base64-secret-meta",
      },
    );

    expect(spy).toHaveBeenCalledTimes(1);
    const line = spy.mock.calls[0][0];
    expect(typeof line).toBe("string");
    expect(line).not.toContain("\n");

    const parsed = JSON.parse(line) as Record<string, unknown>;
    expect(parsed).toEqual({
      traceId: "abcd1234",
      event: "email.ingest",
      outcome: "reject",
      errorCode: "non_trace_before_ar",
      agentId: "agent-alpha",
      toolName: "inbox_read",
      itemId: "0190-item",
      requestId: "0190-req",
      collection: "inbox",
      headerNames: ["from", "authentication-results", "x-bad"],
      itemCount: 2,
      tagCount: 1,
      attachmentCount: 3,
      rawSize: 4096,
      contentBytes: 1024,
      attachmentBytes: 2048,
      parseMs: 12,
      blobMs: 34,
      aiMs: 55,
      scannedCount: 10,
      redactionCount: 4,
      markdownBytes: 2048,
      durationMs: 56,
      status: 400,
      ipTag: "0123abcd",
    });
  });

  it("drops headerNames when errorCode is not a header-position reject", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    logEvent(
      { logEnabled: true },
      {
        traceId: "abcd1234",
        event: "email.ingest",
        outcome: "reject",
        errorCode: "oversize_raw_email",
        headerNames: ["received", "from"],
      },
    );
    const parsed = JSON.parse(spy.mock.calls[0][0]) as Record<string, unknown>;
    expect(parsed.headerNames).toBeUndefined();
    expect(parsed.errorCode).toBe("oversize_raw_email");
  });

  it("drops non-scalar values on allowlisted keys (objects, arrays, null, NaN, Infinity, BigInt)", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    logEvent(
      { logEnabled: true },
      {
        traceId: "abcd1234",
        event: "mcp.call",
        outcome: "ok",
        agentId: { nested: "secret" },
        toolName: ["inbox_read"],
        itemId: null,
        rawSize: Number.NaN,
        contentBytes: Number.POSITIVE_INFINITY,
        attachmentBytes: Number.NEGATIVE_INFINITY,
        parseMs: BigInt(42),
        durationMs: 12.5,
        status: 200,
      },
    );
    const parsed = JSON.parse(spy.mock.calls[0][0]) as Record<string, unknown>;
    expect(parsed).toEqual({
      traceId: "abcd1234",
      event: "mcp.call",
      outcome: "ok",
      durationMs: 12.5,
      status: 200,
    });
  });

  it("emits nothing when logEnabled is false", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    logEvent(
      { logEnabled: false },
      { traceId: "abcd1234", event: "mcp.call", outcome: "ok" },
    );
    expect(spy).not.toHaveBeenCalled();
  });
});
