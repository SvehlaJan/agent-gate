import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import vm from "node:vm";
import * as workerAnon from "../../src/anonymizer.ts";

const ROOT = resolve(import.meta.dirname, "../..");

function loadBrowserAnonymizer() {
  const assetTs = readFileSync(resolve(ROOT, "src/assets/anonymizer-js.ts"), "utf8");
  const match = /export const ANONYMIZER_JS = (".+");\s*$/s.exec(assetTs);
  assert.ok(match, "Could not extract ANONYMIZER_JS string literal");
  const scriptSource = JSON.parse(match[1]);
  const sandbox = { window: {}, TextDecoder, TextEncoder, URL };
  vm.runInNewContext(scriptSource, sandbox);
  assert.ok(sandbox.window.AgentGateAnonymizer, "window.AgentGateAnonymizer missing");
  return sandbox.window.AgentGateAnonymizer;
}

test("anonymizer browser asset is in sync with src/anonymizer.ts", () => {
  execFileSync(process.execPath, [resolve(ROOT, "scripts/sync-anonymizer-asset.mjs"), "--check"], {
    stdio: "pipe",
  });
});

test("browser ANONYMIZER_JS matches Worker src/anonymizer.ts across CZ/SK/PL/URL/secret vectors", () => {
  const browserAnon = loadBrowserAnonymizer();

  const profile = workerAnon.buildEffectiveProfile(
    {
      v: 1,
      owner: {
        names: ["Jan* Novák*", "Michał Kowalski*"],
        emails: ["me@example.org"],
        phones: ["+420 777 123 456"],
        addresses: ["Korunní 42*"],
        bankAccounts: ["19-2000145399/0800"],
        custom: [{ label: "ICO", pattern: "12345678" }],
      },
      globalRules: {
        redactAllEmails: true,
        redactAllPhones: false,
        redactAllBankAccounts: true,
      },
    },
    ["owner@example.com"],
  );

  const samples = [
    "Pro Jana Nováka, Jan\nNovák a Michal Kowalskiego, Korunni 42a.",
    "Email owner+alza@example.com, me@example.org, vendor@shop.cz, IČO 12345678.",
    "Phone +420 777-123-456 vs Order 9977712345600, Bank 19-2000145399/0800.",
    "Link [Track](https://shop.cz/go?e=owner%40example.com&n=Jan+Nov%C3%A1k) and [OK](https://shop.cz/123).",
    "Sub [S](https://shop.cz/go?email=owner+alza%40example.com) and [P](https://shop.cz/go?phone=+420777123456).",
    "RČ 953015/1231, bad 950231/1234, slashless 9530151234, JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_xyz.",
    "PESEL 90051212345 check or 04222912340 and sk_live_1234567890abcdef1234.",
    "OTP [LI](https://www.linkedin.com/comm/jobs/view/4507054171/?otpToken=MGYxZTRkODQyNDU3) vs https://www.linkedin.com/comm/jobs/view/4507054171/.",
  ];

  for (const sample of samples) {
    const wRes = workerAnon.anonymizeText(
      sample,
      profile,
      workerAnon.createAnonymizerContext(),
      ["ThirdParty*"],
    );
    const bRes = browserAnon.anonymizeText(
      sample,
      profile,
      browserAnon.createAnonymizerContext(),
      ["ThirdParty*"],
    );
    assert.deepEqual(
      JSON.parse(JSON.stringify({ text: bRes.text, spans: bRes.spans, count: bRes.count })),
      JSON.parse(JSON.stringify({ text: wRes.text, spans: wRes.spans, count: wRes.count })),
    );
  }
});
