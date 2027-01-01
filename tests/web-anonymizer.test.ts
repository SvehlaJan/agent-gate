import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { importAesKey, sealAnonymizerProfile, signSessionToken } from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import type { Env } from "../src/types";
import { handleWebRequest } from "../src/web/routes";

const typedEnv = env as Env;
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";

function getGateStub(): DurableObjectStub<GateDO> {
  return typedEnv.GATE_DO.get(
    typedEnv.GATE_DO.idFromName("gate"),
  ) as DurableObjectStub<GateDO>;
}

async function resetConfig(): Promise<void> {
  await runInDurableObject(getGateStub(), async (_instance, state) => {
    state.storage.sql.exec("DELETE FROM config");
  });
}

async function makeSessionHeader(): Promise<string> {
  const token = await signSessionToken(
    typedEnv.SESSION_SECRET,
    Date.now() + 60_000,
  );
  return `Bearer ${token}`;
}

function callWeb(request: Request): Promise<Response | null> {
  return handleWebRequest(request, new URL(request.url), typedEnv, "trace123");
}

describe("anonymizer profile API & asset", () => {
  beforeEach(async () => {
    await resetConfig();
  });

  it("serves /assets/anonymizer.js with no-store and nosniff", async () => {
    const res = await callWeb(new Request(`${PUBLIC_ORIGIN}/assets/anonymizer.js`));
    expect(res).not.toBeNull();
    expect(res!.status).toBe(200);
    expect(res!.headers.get("Content-Type")).toContain("application/javascript");
    expect(res!.headers.get("Cache-Control")).toBe("no-store");
    expect(res!.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const body = await res!.text();
    expect(body).toContain("window.AgentGateAnonymizer");
  });

  it("serves /items referencing /assets/anonymizer.js with strict CSP and zero inline scripts", async () => {
    const res = await callWeb(new Request(`${PUBLIC_ORIGIN}/items`));
    expect(res).not.toBeNull();
    expect(res!.status).toBe(200);
    expect(res!.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
    const html = await res!.text();
    expect(html).toContain('<script src="/assets/anonymizer.js" defer></script>');
    expect(html).toContain('id="privacy-modal-scrim"');
    expect(html).toContain('id="pii-unconfigured-banner"');
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/i);
  });

  it("rejects unauthenticated GET/PUT, mismatched Origin, non-JSON, and oversized bodies", async () => {
    const getUnauth = await callWeb(new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`));
    expect(getUnauth!.status).toBe(401);

    const auth = await makeSessionHeader();

    const putOrigin = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
        method: "PUT",
        headers: {
          Authorization: auth,
          Origin: "https://evil.example",
          "Content-Type": "application/json",
        },
        body: "{}",
      }),
    );
    expect(putOrigin!.status).toBe(403);

    const putCt = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
        method: "PUT",
        headers: {
          Authorization: auth,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "text/plain",
        },
        body: "{}",
      }),
    );
    expect(putCt!.status).toBe(415);

    const putBig = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
        method: "PUT",
        headers: {
          Authorization: auth,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ pad: "x".repeat(70_000) }),
      }),
    );
    expect(putBig!.status).toBe(413);
  });

  it("round-trips sealed anonymizer profile without plaintext in SQLite or logs", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const auth = await makeSessionHeader();

      // Unconfigured initial GET
      const getEmpty = await callWeb(
        new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
          headers: { Authorization: auth },
        }),
      );
      expect(getEmpty!.status).toBe(200);
      const emptyData = (await getEmpty!.json()) as {
        configured: boolean;
        autoSeededEmails: string[];
        profile: { v: number; owner: { names: string[] } };
      };
      expect(emptyData.configured).toBe(false);
      expect(emptyData.autoSeededEmails).toEqual(["owner@example.com"]);
      expect(emptyData.profile.owner.names).toEqual([]);

      // PUT valid profile with distinctive synthetic PII
      const secretName = "Zuzana Testovaci";
      const secretBank = "EX00-1234-5678-9012";
      const payload = {
        v: 1,
        owner: {
          names: [secretName],
          emails: ["Me@Example.org"],
          phones: ["+1 555 010 0199"],
          addresses: ["Main Street 42"],
          bankAccounts: [secretBank],
          custom: [{ label: "tax_id", pattern: "12345678" }],
        },
      };

      const putRes = await callWeb(
        new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
          method: "PUT",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(payload),
        }),
      );
      expect(putRes!.status).toBe(200);
      const putData = (await putRes!.json()) as { configured: boolean; ok: boolean };
      expect(putData.ok).toBe(true);
      expect(putData.configured).toBe(true);

      // Verify SQLite stores ONLY sealed ciphertext (no plaintext PII)
      const storedRaw = await runInDurableObject(getGateStub(), async (_instance, state) => {
        const rows = state.storage.sql
          .exec<{ value: string }>(
            "SELECT value FROM config WHERE key = 'anonymizer_profile_json'",
          )
          .toArray();
        return rows[0]?.value ?? "";
      });
      expect(storedRaw).toContain('"alg":"A256GCM"');
      expect(storedRaw).not.toContain(secretName);
      expect(storedRaw).not.toContain(secretBank);
      expect(storedRaw).not.toContain("me@example.org");

      // Verify allowlist log never includes PII values
      const logLines = logSpy.mock.calls.map((c) => String(c[0]));
      expect(logLines.some((l) => l.includes('"event":"anonymizer.update"'))).toBe(true);
      for (const line of logLines) {
        expect(line).not.toContain(secretName);
        expect(line).not.toContain(secretBank);
        expect(line).not.toContain("12345678");
      }

      // GET decrypts back cleanly
      const getSaved = await callWeb(
        new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
          headers: { Authorization: auth },
        }),
      );
      expect(getSaved!.status).toBe(200);
      const savedData = (await getSaved!.json()) as {
        configured: boolean;
        profile: {
          owner: {
            names: string[];
            emails: string[];
            custom: Array<{ label: string; pattern: string }>;
          };
        };
      };
      expect(savedData.configured).toBe(true);
      expect(savedData.profile.owner.names).toEqual([secretName]);
      expect(savedData.profile.owner.emails).toEqual(["me@example.org"]);
      expect(savedData.profile.owner.custom).toEqual([{ label: "TAX_ID", pattern: "12345678" }]);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("clears all PII textareas on lockAndWipe and logs http.error on corrupt GET profile", async () => {
    const assetRes = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/assets/items.js`),
    );
    const itemsJs = await assetRes!.text();
    const lockMatch = /function lockAndWipe\(\) \{([\s\S]*?)\n  \}/.exec(itemsJs);
    expect(lockMatch).not.toBeNull();
    const lockBody = lockMatch![1];
    for (const field of [
      "privacyNames.value = \"\"",
      "privacyEmails.value = \"\"",
      "privacyPhones.value = \"\"",
      "privacyAddresses.value = \"\"",
      "privacyBanks.value = \"\"",
    ]) {
      expect(lockBody).toContain(field);
    }

    // Corrupt stored envelope -> GET logs event: "http.error" (not "anonymizer.update")
    await runInDurableObject(getGateStub(), async (_instance, state) => {
      state.storage.sql.exec(
        `INSERT INTO config (key, value) VALUES ('anonymizer_profile_json', '{"v":1,"alg":"A256GCM","payload":{"iv":"AAAA","ct":"BBBB"}}')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      );
    });
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const auth = await makeSessionHeader();
      const res = await callWeb(
        new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
          headers: { Authorization: auth },
        }),
      );
      expect(res!.status).toBe(500);
      const lines = logSpy.mock.calls.map((c) => String(c[0]));
      expect(lines.some((l) => l.includes('"event":"http.error"') && l.includes('"errorCode":"corrupt_profile"'))).toBe(true);
      expect(lines.some((l) => l.includes('"event":"anonymizer.update"'))).toBe(false);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("strips legacy globalRules when reading previously stored sealed profiles", async () => {
    const inboxKeyBytes = Uint8Array.from(atob(typedEnv.INBOX_KEY), (c) =>
      c.charCodeAt(0),
    );
    const inboxKey = await importAesKey(inboxKeyBytes, ["encrypt"]);
    const legacyEnvelope = await sealAnonymizerProfile(
      inboxKey,
      JSON.stringify({
        v: 1,
        owner: {
          names: ["Legacy Owner"],
          emails: [],
          phones: [],
          addresses: [],
          bankAccounts: [],
          custom: [],
        },
        globalRules: {
          redactAllEmails: true,
          redactAllPhones: false,
          redactAllBankAccounts: true,
        },
      }),
    );

    await runInDurableObject(getGateStub(), async (_instance, state) => {
      state.storage.sql.exec(
        `INSERT INTO config (key, value) VALUES ('anonymizer_profile_json', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        JSON.stringify(legacyEnvelope),
      );
    });

    const auth = await makeSessionHeader();
    const res = await callWeb(
      new Request(`${PUBLIC_ORIGIN}/api/anonymizer-profile`, {
        headers: { Authorization: auth },
      }),
    );
    expect(res!.status).toBe(200);
    const data = (await res!.json()) as {
      configured: boolean;
      profile: Record<string, unknown> & { owner: { names: string[] } };
    };
    expect(data.configured).toBe(true);
    expect(data.profile.owner.names).toEqual(["Legacy Owner"]);
    expect("globalRules" in data.profile).toBe(false);
  });
});
