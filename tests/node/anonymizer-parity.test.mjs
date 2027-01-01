import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";
import * as workerAnon from "../../src/anonymizer.ts";
import { ANONYMIZER_JS } from "../../src/assets/anonymizer-js.ts";
import { APPROVE_JS } from "../../src/assets/approve-js.ts";
import { CRYPTO_JS } from "../../src/assets/crypto-js.ts";
import { ITEMS_JS } from "../../src/assets/items-js.ts";
import { SETUP_JS } from "../../src/assets/setup-js.ts";

const ROOT = resolve(import.meta.dirname, "../..");

function loadBrowserAnonymizer() {
  const sandbox = { window: {}, TextDecoder, TextEncoder, URL, URLSearchParams };
  vm.runInNewContext(ANONYMIZER_JS, sandbox);
  assert.ok(sandbox.window.AgentGateAnonymizer, "window.AgentGateAnonymizer missing");
  return sandbox.window.AgentGateAnonymizer;
}

test("anonymizer browser asset is in sync with src/anonymizer.ts", () => {
  execFileSync(process.execPath, [resolve(ROOT, "scripts/sync-anonymizer-asset.mjs"), "--check"], {
    stdio: "pipe",
  });
});

test("browser ANONYMIZER_JS matches Worker src/anonymizer.ts across US/EU/URL/secret vectors", () => {
  const browserAnon = loadBrowserAnonymizer();

  const profile = workerAnon.buildEffectiveProfile(
    {
      v: 1,
      owner: {
        names: ["René* Lefèvre*", "Søren* Müller*", "Łukasz*"],
        emails: ["me@example.org"],
        phones: ["+1 555 010 0199", "+49 151 234 56789"],
        addresses: ["Straße 42*", "Rue Étoile 42*"],
        bankAccounts: ["DE89 3704 0044 0532 0130 00", "FR76 3000 6000 0112 3456 7890 189"],
        custom: [{ label: "TAXID", pattern: "12345678" }],
      },
    },
    ["owner@example.com"],
  );

  const samples = [
    "For Rene Lefevre, René\nLefèvre, Soren Muller, Lukasz at Strasse 42a & Rue Etoile 42b.",
    "File invoice_Muller_2026.pdf and _René Lefèvre_ and NFD Rene\u0301!",
    "Email owner+shop@example.com, me@example.org, vendor@shop.example, ID 12345678.",
    "Phone +1 555-010-0199 vs Order 99555010019900, DE +49 151 2345 6789, Bank DE89370400440532013000.",
    "Link [Track](https://shop.example/go?e=owner%40example.com&n=Ren%C3%A9+Lef%C3%A8vre) and [OK](https://shop.example/123).",
    "Sub [S](https://shop.example/go?email=owner+shop%40example.com) and [P](https://shop.example/go?phone=+15550100199).",
    "Encoded mailto:owner%40example.com and tel:%2B15550100199 and plain mailto:owner@example.com.",
    "Nested https://click.example.com/r?url=https%3A%2F%2Fapp.example.com%2Flogin%3FotpToken%3Dsecret123456789.",
    "Frag https://app.example.com/cb#access_token=abcdef1234567890 and https://app.example.com/#/cb?id_token=abcdef1234567890.",
    "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_xyz and sk_live_1234567890abcdef1234.",
    "OTP [LI](https://www.linkedin.com/comm/jobs/view/4507054171/?otpToken=MGYxZTRkODQyNDU3) vs https://www.linkedin.com/comm/jobs/view/4507054171/.",
  ];

  for (const sample of samples) {
    const wRes = workerAnon.anonymizeText(sample, profile);
    const bRes = browserAnon.anonymizeText(sample, profile);
    assert.deepEqual(
      JSON.parse(JSON.stringify({ text: bRes.text, spans: bRes.spans, count: bRes.count })),
      JSON.parse(JSON.stringify({ text: wRes.text, spans: wRes.spans, count: wRes.count })),
    );
  }
});

test("all browser JS assets parse cleanly and ITEMS_JS preserves year regex escape", () => {
  const assets = [
    ["anonymizer-js.ts", ANONYMIZER_JS],
    ["approve-js.ts", APPROVE_JS],
    ["crypto-js.ts", CRYPTO_JS],
    ["items-js.ts", ITEMS_JS],
    ["setup-js.ts", SETUP_JS],
  ];
  for (const [name, source] of assets) {
    assert.doesNotThrow(() => new Function(source), `${name} failed to parse`);
  }
  assert.ok(
    ITEMS_JS.includes("/^\\d{4}$/.test(y)"),
    "ITEMS_JS must contain escaped /^\\d{4}$/.test(y) at runtime",
  );
  // Ensure no asset template literal accidentally dropped a regex shorthand backslash.
  for (const file of [
    "src/assets/approve-js.ts",
    "src/assets/crypto-js.ts",
    "src/assets/items-js.ts",
    "src/assets/setup-js.ts",
  ]) {
    const raw = readFileSync(resolve(ROOT, file), "utf8");
    const lines = raw.split("\n");
    for (let i = 0; i < lines.length; i++) {
      assert.equal(
        /(?<!\\)\\[dswbDSWB]/.test(lines[i]),
        false,
        `${file}:${i + 1} has unescaped regex shorthand in template literal: ${lines[i].trim()}`,
      );
    }
  }
});
