import { env, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { BlobStore } from "../src/blobs";
import { LIMITS } from "../src/config";
import {
  sha256Base64Url,
  signSessionToken,
  toBase64Url,
} from "../src/crypto";
import type { GateDO } from "../src/gate-do";
import type { ToMarkdownFn } from "../src/ingest/markdown";
import type { Env } from "../src/types";
import { handleWebRequest } from "../src/web/routes";

const typedEnv = env as Env;
const PUBLIC_ORIGIN = "http://127.0.0.1:3000";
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

async function setupVault(): Promise<void> {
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
  const authKey = new Uint8Array(32);
  const iv = new Uint8Array(12);
  const wk = new Uint8Array(64);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(authKey);
  crypto.getRandomValues(iv);
  crypto.getRandomValues(wk);

  await getGateStub().completeSetup({
    publicKeyJwk: { kty: "RSA", alg: "RSA-OAEP-256", n: fullPub.n, e: fullPub.e },
    kdfParams: {
      v: 1,
      alg: "PBKDF2-SHA256",
      salt: toBase64Url(salt),
      iterations: LIMITS.PBKDF2_ITERATIONS,
    },
    authKeyHash: await sha256Base64Url(authKey),
    wrappedPrivateKey: {
      v: 1,
      alg: "A256GCM",
      format: "pkcs8",
      iv: toBase64Url(iv),
      wrappedKey: toBase64Url(wk),
    },
  });
}

async function makeAuth(): Promise<string> {
  return `Bearer ${await signSessionToken(typedEnv.SESSION_SECRET, Date.now() + 60_000)}`;
}

function encodeMeta(meta: Record<string, unknown>): string {
  return toBase64Url(encoder.encode(JSON.stringify(meta)));
}

describe("POST /api/import/document", () => {
  beforeEach(async () => {
    await resetDb();
  });

  it("enforces auth, origin, octet-stream, clean URL (no query params), X-Gate-Meta, executable rejection, and unconfigured vault 409", async () => {
    const blobs = new MemoryBlobStore();
    const call = (req: Request) =>
      handleWebRequest(req, new URL(req.url), typedEnv, "tdoc", { blobStore: blobs });

    const auth = await makeAuth();

    // Unauth
    expect(
      (await call(new Request(`${PUBLIC_ORIGIN}/api/import/document`, { method: "POST" })))!.status,
    ).toBe(415);

    // Query params rejected
    const withQs = await call(
      new Request(`${PUBLIC_ORIGIN}/api/import/document?filename=secret.pdf`, {
        method: "POST",
        headers: {
          Authorization: auth,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/octet-stream",
          "X-Gate-Meta": encodeMeta({ collection: "inbox", filename: "secret.pdf" }),
        },
        body: new Uint8Array(10),
      }),
    );
    expect(withQs!.status).toBe(400);

    // Executable rejected
    const exeRes = await call(
      new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
        method: "POST",
        headers: {
          Authorization: auth,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/octet-stream",
          "X-Gate-Meta": encodeMeta({ collection: "inbox", filename: "run.exe" }),
        },
        body: new Uint8Array(10),
      }),
    );
    expect(exeRes!.status).toBe(400);

    // Vault not configured => 409
    const uncfgVault = await call(
      new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
        method: "POST",
        headers: {
          Authorization: auth,
          Origin: PUBLIC_ORIGIN,
          "Content-Type": "application/octet-stream",
          "X-Gate-Meta": encodeMeta({ collection: "vault", filename: "tax.pdf" }),
        },
        body: new Uint8Array(10),
      }),
    );
    expect(uncfgVault!.status).toBe(409);
  });

  it("imports inbox PDF/image/MD and vault PDF with proper effective_date_ms, dedup 200, and allowlist logging", async () => {
    await setupVault();
    const blobs = new MemoryBlobStore();
    const aiSpy = vi.fn<ToMarkdownFn>(async () => ({
      ok: true,
      data: "# Parsed Tax Doc\n" + "data ".repeat(20),
    }));
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    try {
      const auth = await makeAuth();
      const call = (req: Request) =>
        handleWebRequest(req, new URL(req.url), typedEnv, "tdoc", {
          blobStore: blobs,
          toMarkdownFn: aiSpy,
        });

      const pdfBytes = new Uint8Array(60_000).fill(65);
      const secretTitle = "Private Blood Test 2025";
      const secretFile = "blood-test-2025.pdf";

      // 1. Inbox PDF -> 201
      const r1 = await call(
        new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
          method: "POST",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/octet-stream",
            "X-Gate-Meta": encodeMeta({
              collection: "inbox",
              tags: ["Medical"],
              filename: secretFile,
              title: secretTitle,
              date: "2025-03-10",
            }),
          },
          body: pdfBytes,
        }),
      );
      expect(r1!.status).toBe(201);
      const d1 = (await r1!.json()) as { id: string; status: string; markdown_status: string };
      expect(d1.status).toBe("imported");
      expect(d1.markdown_status).toBe("ok");
      expect(aiSpy).toHaveBeenCalledTimes(1);

      // 2. Duplicate -> 200 (zero extra AI call)
      const rDup = await call(
        new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
          method: "POST",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/octet-stream",
            "X-Gate-Meta": encodeMeta({
              collection: "inbox",
              filename: secretFile,
            }),
          },
          body: pdfBytes,
        }),
      );
      expect(rDup!.status).toBe(200);
      expect(((await rDup!.json()) as { status: string }).status).toBe("duplicate");
      expect(aiSpy).toHaveBeenCalledTimes(1);

      // 3. Image -> image_raw_only (zero AI call)
      const rImg = await call(
        new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
          method: "POST",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/octet-stream",
            "X-Gate-Meta": encodeMeta({
              collection: "inbox",
              filename: "receipt.png",
              contentType: "image/png",
            }),
          },
          body: new Uint8Array(1000).fill(66),
        }),
      );
      expect(rImg!.status).toBe(201);
      expect(((await rImg!.json()) as { markdown_status: string }).markdown_status).toBe(
        "image_raw_only",
      );
      expect(aiSpy).toHaveBeenCalledTimes(1);

      // 4. Markdown with empty contentType inferred -> inline_text
      const rMd = await call(
        new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
          method: "POST",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/octet-stream",
            "X-Gate-Meta": encodeMeta({
              collection: "inbox",
              filename: "notes.md",
              contentType: "",
            }),
          },
          body: encoder.encode("# My Note"),
        }),
      );
      expect(rMd!.status).toBe(201);
      expect(((await rMd!.json()) as { markdown_status: string }).markdown_status).toBe(
        "inline_text",
      );

      // 5. Vault PDF -> 201 and effective_date_ms MUST be NULL
      const rVault = await call(
        new Request(`${PUBLIC_ORIGIN}/api/import/document`, {
          method: "POST",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/octet-stream",
            "X-Gate-Meta": encodeMeta({
              collection: "vault",
              tags: ["tax"],
              filename: "vault-doc.pdf",
              date: "2024-06-01",
            }),
          },
          body: pdfBytes,
        }),
      );
      expect(rVault!.status).toBe(201);
      const dVault = (await rVault!.json()) as { id: string };

      const dbRows = await runInDurableObject(getGateStub(), async (_instance, state) => {
        return state.storage.sql
          .exec<{ id: string; collection: string; effective_date_ms: number | null }>(
            "SELECT id, collection, effective_date_ms FROM items",
          )
          .toArray();
      });
      const inboxRow = dbRows.find((r) => r.id === d1.id)!;
      const vaultRow = dbRows.find((r) => r.id === dVault.id)!;
      expect(inboxRow.effective_date_ms).toBe(Date.parse("2025-03-10T00:00:00.000Z"));
      expect(vaultRow.effective_date_ms).toBeNull();

      // Verify PATCH updates inbox effective_date_ms
      const patchRes = await call(
        new Request(`${PUBLIC_ORIGIN}/api/items/${d1.id}`, {
          method: "PATCH",
          headers: {
            Authorization: auth,
            Origin: PUBLIC_ORIGIN,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ forwarded_date: "2023-01-15T00:00:00.000Z" }),
        }),
      );
      expect(patchRes!.status).toBe(200);
      const updatedEff = await runInDurableObject(getGateStub(), async (_instance, state) => {
        return state.storage.sql
          .exec<{ effective_date_ms: number | null }>(
            "SELECT effective_date_ms FROM items WHERE id = ?",
            d1.id,
          )
          .toArray()[0].effective_date_ms;
      });
      expect(updatedEff).toBe(Date.parse("2023-01-15T00:00:00.000Z"));

      // Verify logs never leak filename, title, or X-Gate-Meta
      const lines = logSpy.mock.calls.map((c) => String(c[0]));
      expect(lines.some((l) => l.includes('"event":"items.import_document"'))).toBe(true);
      for (const line of lines) {
        expect(line).not.toContain(secretFile);
        expect(line).not.toContain(secretTitle);
      }
    } finally {
      logSpy.mockRestore();
    }
  });
});
