import { describe, expect, it } from "vitest";
import {
  ANONYMIZER_LIMITS,
  anonymizeText,
  buildEffectiveProfile,
  createEmptyProfile,
  validateAnonymizerProfile,
} from "../src/anonymizer";

describe("anonymizer engine", () => {
  it("folds US/EU diacritics and non-decomposing Latin letters (ß, ø, ł, đ, æ, œ) across whitespace/newlines", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["René* Lefèvre*", "Søren* Müller*", "Łukasz*"];
    profile.owner.addresses = ["Straße 42*", "Rue Étoile 42*"];

    const input =
      "Order for Rene Lefevre, also René\nLefèvre, Soren Muller, and Lukasz at Strasse 42a & Rue Etoile 42b. " +
      "Vendor: Muller Corp & Rene Holdings.";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "Order for [OWNER_NAME], also [OWNER_NAME], [OWNER_NAME], and [OWNER_NAME] at [OWNER_ADDRESS] & [OWNER_ADDRESS]. " +
        "Vendor: Muller Corp & Rene Holdings.",
    );
    expect(res.count).toBe(6);
    expect(input.slice(res.spans[0].start, res.spans[0].end)).toBe("Rene Lefevre");
    expect(input.slice(res.spans[1].start, res.spans[1].end)).toBe("René\nLefèvre");
    expect(input.slice(res.spans[2].start, res.spans[2].end)).toBe("Soren Muller");
    expect(input.slice(res.spans[3].start, res.spans[3].end)).toBe("Lukasz");
    expect(input.slice(res.spans[4].start, res.spans[4].end)).toBe("Strasse 42a");
    expect(input.slice(res.spans[5].start, res.spans[5].end)).toBe("Rue Etoile 42b");

    // Verify 1-to-2 expansions map offsets back accurately (ß→ss, æ→ae, œ→oe)
    const expProfile = createEmptyProfile();
    expProfile.owner.addresses = ["Straße"];
    expProfile.owner.names = ["Cæsar", "Cœur"];
    const expInput = "At Strasse, Caesar, and Coeur today; also Straße, Cæsar, Cœur!";
    const expRes = anonymizeText(expInput, expProfile);
    expect(expRes.text).toBe(
      "At [OWNER_ADDRESS], [OWNER_NAME], and [OWNER_NAME] today; also [OWNER_ADDRESS], [OWNER_NAME], [OWNER_NAME]!",
    );
    expect(expRes.count).toBe(6);
  });

  it("matches underscore-delimited owner PII in filenames, Markdown italics, and URL slugs", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["René* Lefèvre*", "Müller*"];

    expect(anonymizeText("invoice_Muller_2026.pdf", profile).text).toBe(
      "invoice_[OWNER_NAME]_2026.pdf",
    );
    expect(anonymizeText("Hello _René Lefèvre_!", profile).text).toBe(
      "Hello _[OWNER_NAME]_!",
    );
    expect(anonymizeText("[Link](https://example.com/user_muller_123)", profile).text).toBe(
      "[Link]([REDACTED_URL])",
    );
  });

  it("handles NFD combining marks without dangling accents or mid-word false positives", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["René", "Café"];

    expect(anonymizeText("Hello Rene\u0301!", profile).text).toBe(
      "Hello [OWNER_NAME]!",
    );
    expect(anonymizeText("Visit Cafe\u0301!", profile).text).toBe(
      "Visit [OWNER_NAME]!",
    );
    // Exact literal "Café" MUST NOT match inside NFD "Cafés".
    expect(anonymizeText("Visit Cafe\u0301s!", profile).text).toBe(
      "Visit Cafe\u0301s!",
    );
  });

  it("matches owner emails including +subaddress without clipping other users", () => {
    const profile = buildEffectiveProfile(null, ["Owner@Example.com"]);
    const input =
      "From: owner@example.com, Alias: OWNER+shop@example.com, Other: coowner@example.com, Vendor: support@shop.example";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "From: [OWNER_EMAIL], Alias: [OWNER_EMAIL], Other: coowner@example.com, Vendor: support@shop.example",
    );
    expect(res.count).toBe(2);
  });

  it("matches format-agnostic phones with non-digit boundaries and generic +CC/00CC prefixes", () => {
    const profile = createEmptyProfile();
    profile.owner.phones = ["+1 555 010 0199", "+33 6 12 34 56 78"];

    const input =
      "US: +1 555-010-0199, 0015550100199, (555) 010.0199; FR: +33612345678; " +
      "OrderID: 99555010019900; Tracking: 1235550100199";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "US: [OWNER_PHONE], [OWNER_PHONE], [OWNER_PHONE]; FR: [OWNER_PHONE]; " +
        "OrderID: 99555010019900; Tracking: 1235550100199",
    );
  });

  it("matches owner bank accounts and IBANs ignoring spaces and hyphens", () => {
    const profile = createEmptyProfile();
    profile.owner.bankAccounts = [
      "DE89 3704 0044 0532 0130 00",
      "FR76 3000 6000 0112 3456 7890 189",
      "GB29 NWBK 6016 1331 9268 19",
    ];

    const input =
      "DE: DE89370400440532013000; " +
      "FR: FR76-3000-6000-0112-3456-7890-189; " +
      "GB: GB29 - NWBK 6016 1331 9268 19; " +
      "Vendor: DE00 0000 0000 0000 0000 00";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "DE: [OWNER_IBAN]; FR: [OWNER_IBAN]; GB: [OWNER_IBAN]; Vendor: DE00 0000 0000 0000 0000 00",
    );
  });

  it("redacts JWTs and high-confidence secret prefixes with static [SECRET]", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_xyz";
    const apiKey = "sk_live_1234567890abcdef1234";
    const res = anonymizeText(`jwt=${jwt} key=${apiKey}`, createEmptyProfile());
    expect(res.text).toBe("jwt=[SECRET] key=[SECRET]");
  });

  it("resolves overlaps priority-first so owner rules beat earlier-starting secret rules", () => {
    const profile = createEmptyProfile();
    profile.owner.custom = [{ label: "TOKEN", pattern: "OWNERSECRET1234567890" }];
    profile.owner.emails = ["owner@example.com"];

    // Lower-priority universal secret prefix starts 8 chars earlier (sk-proj-) than owner custom rule
    const input = "Use sk-proj-OWNERSECRET1234567890 and mail owner@example.com or vendor@shop.example";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "Use sk-proj-[OWNER_TOKEN] and mail [OWNER_EMAIL] or vendor@shop.example",
    );
  });

  it("scrubs URL-encoded owner PII in Markdown, bare URLs, and encoded/query mailto:/tel: URIs", () => {
    const profile = buildEffectiveProfile(
      {
        ...createEmptyProfile(),
        owner: {
          names: ["René* Lefèvre*"],
          emails: [],
          phones: ["+1 555 010 0199"],
          addresses: [],
          bankAccounts: [],
          custom: [],
        },
      },
      ["owner@example.com"],
    );

    const input =
      "See [Track order](https://shop.example/track?email=owner%40example.com&name=Ren%C3%A9+Lef%C3%A8vre) " +
      "[Sub](https://shop.example/go?email=owner+shop%40example.com) " +
      "[Tel](https://shop.example/go?phone=+15550100199) " +
      "EncMail [Mail](mailto:owner%40example.com) " +
      "BareMail mailto:owner%40example.com " +
      "EncTel tel:%2B15550100199 " +
      "PlainMail mailto:owner@example.com " +
      "VendorMail mailto:support@shop.example " +
      "Clean [OK](https://shop.example/order/123) and broken https://shop.example/%ZZ%20test";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "See [Track order]([REDACTED_URL]) " +
        "[Sub]([REDACTED_URL]) " +
        "[Tel]([REDACTED_URL]) " +
        "EncMail [Mail]([REDACTED_URL]) " +
        "BareMail [REDACTED_URL] " +
        "EncTel [REDACTED_URL] " +
        "PlainMail mailto:[OWNER_EMAIL] " +
        "VendorMail mailto:support@shop.example " +
        "Clean [OK](https://shop.example/order/123) and broken https://shop.example/%ZZ%20test",
    );
  });

  it("scrubs auth tokens in query params, 1-level nested redirects, and URL #fragments", () => {
    const profile = createEmptyProfile();
    const input =
      "[LI](https://www.linkedin.com/comm/jobs/view/4507054171/?otpToken=MGYxZTRkODQyNDU3OWYy) " +
      "[Mid](https://www.linkedin.com/comm/feed/?midToken=AQG2w7ILS_im5A&midSig=17mXG9hy) " +
      "Bare https://app.example/magic?access_token=abcd1234efgh5678 " +
      "Magic https://app.example/login?magic_token=9876543210abcdef " +
      "Generic https://app.example/dl?token=a1b2c3d4e5f6g7h8 " +
      "Sig https://app.example/dl?sig=abcdefghijklmnopqrstuvwxyz " +
      "Nested https://click.example.com/r?url=https%3A%2F%2Fapp.example.com%2Flogin%3FotpToken%3Dsecret123456789 " +
      "Frag1 https://app.example.com/cb#access_token=abcdef1234567890 " +
      "Frag2 https://app.example.com/app#/cb?id_token=abcdef1234567890 " +
      "Clean1 https://www.linkedin.com/comm/jobs/view/4507054171/ " +
      "Clean2 https://shop.example/order?id=42&keywords=ai+engineer&lang=en " +
      "Clean3 https://example.com/x?token=short";
    const res = anonymizeText(input, profile);
    expect(res.text).toBe(
      "[LI]([REDACTED_URL]) " +
        "[Mid]([REDACTED_URL]) " +
        "Bare [REDACTED_URL] " +
        "Magic [REDACTED_URL] " +
        "Generic [REDACTED_URL] " +
        "Sig [REDACTED_URL] " +
        "Nested [REDACTED_URL] " +
        "Frag1 [REDACTED_URL] " +
        "Frag2 [REDACTED_URL] " +
        "Clean1 https://www.linkedin.com/comm/jobs/view/4507054171/ " +
        "Clean2 https://shop.example/order?id=42&keywords=ai+engineer&lang=en " +
        "Clean3 https://example.com/x?token=short",
    );
  });

  it("validates profiles strictly and rejects removed globalRules key", () => {
    const legacy = validateAnonymizerProfile({
      v: 1,
      owner: {
        names: [],
        emails: [],
        phones: [],
        addresses: [],
        bankAccounts: [],
        custom: [],
      },
      globalRules: {
        redactAllEmails: false,
        redactAllPhones: false,
        redactAllBankAccounts: false,
      },
    });
    expect(legacy.ok).toBe(false);

    const bad = validateAnonymizerProfile({
      v: 1,
      owner: {
        names: ["No*"],
        emails: [],
        phones: [],
        addresses: [],
        bankAccounts: [],
        custom: [],
      },
    });
    expect(bad.ok).toBe(false);

    const ok = validateAnonymizerProfile({
      v: 1,
      owner: {
        names: ["René* Lefèvre*"],
        emails: ["Owner@Example.com"],
        phones: ["+1 555 010 0199"],
        addresses: [],
        bankAccounts: [],
        custom: [{ label: "tax_id", pattern: "12345678" }],
      },
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.profile.owner.emails).toEqual(["owner@example.com"]);
      expect(ok.profile.owner.custom[0].label).toBe("TAX_ID");
      expect(ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES).toBe(200);
    }
  });

  it("runs linearly on 50 KB adversarial input without ReDoS stalls", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["René* Lefèvre*"];
    profile.owner.phones = ["+1 555 010 0199"];
    profile.owner.bankAccounts = ["DE89 3704 0044 0532 0130 00"];
    const adversarial = "a".repeat(20_000) + " 1234567890".repeat(3_000);
    const start = Date.now();
    const res = anonymizeText(adversarial, profile);
    expect(Date.now() - start).toBeLessThan(1000);
    expect(res.count).toBe(0);
  });

  it("strips compact 2-digit E.164 country codes accurately without losing national digits", () => {
    const profile = createEmptyProfile();
    profile.owner.phones = ["+447700900123", "+4915123456789"];

    const res = anonymizeText(
      "UK: +44 7700 900123 or 07700 900123 or 7700 900123; DE: 151 2345 6789 or +49 151 2345 6789.",
      profile,
    );
    // Strict non-digit boundary preserves unseparated national trunk prefix '0' rather than clipping digits.
    expect(res.text).toBe(
      "UK: [OWNER_PHONE] or 07700 900123 or [OWNER_PHONE]; DE: [OWNER_PHONE] or [OWNER_PHONE].",
    );
  });
});
