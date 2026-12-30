import { describe, expect, it } from "vitest";
import {
  ANONYMIZER_LIMITS,
  anonymizeText,
  buildEffectiveProfile,
  createAnonymizerContext,
  createEmptyProfile,
  findShortWildcardStems,
  validateAnonymizerProfile,
} from "../src/anonymizer";

function computePesel(first10: string): string {
  const weights = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
  let sum = 0;
  for (let i = 0; i < 10; i++) {
    sum += Number(first10[i]) * weights[i];
  }
  const check = (10 - (sum % 10)) % 10;
  return first10 + String(check);
}

function makeRc10(first9: string): string {
  const rem = Number(first9) % 11;
  const check = rem === 10 ? 0 : rem;
  return `${first9.slice(0, 6)}/${first9.slice(6)}${check}`;
}

function computeIban(country: string, bban: string): string {
  const rearranged = bban + country + "00";
  let rem = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) rem = (rem * 10 + (code - 48)) % 97;
    else rem = (rem * 100 + (code - 55)) % 97;
  }
  const check = String(98 - rem).padStart(2, "0");
  return `${country}${check}${bban}`;
}

function luhnComplete(prefix: string): string {
  let sum = 0;
  let dbl = true;
  for (let i = prefix.length - 1; i >= 0; i--) {
    let d = Number(prefix[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  const check = (10 - (sum % 10)) % 10;
  return prefix + String(check);
}

describe("anonymizer engine", () => {
  it("folds CZ/SK/PL diacritics (including ł) and matches multi-word stems across whitespace/newlines", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["Jan* Novák*", "Michał Kowalski*"];
    profile.owner.addresses = ["Korunní 42*"];

    const input =
      "Objednávka pro Jana Nováka, také Jan\nNovák, panu Michal Kowalskiego na Korunni 42a. " +
      "Vendor: Novinky s.r.o. a Janosik.";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "Objednávka pro [OWNER_NAME], také [OWNER_NAME], panu [OWNER_NAME] na [OWNER_ADDRESS]. " +
        "Vendor: Novinky s.r.o. a Janosik.",
    );
    expect(res.count).toBe(4);
    expect(input.slice(res.spans[0].start, res.spans[0].end)).toBe("Jana Nováka");
    expect(input.slice(res.spans[1].start, res.spans[1].end)).toBe("Jan\nNovák");
    expect(input.slice(res.spans[2].start, res.spans[2].end)).toBe("Michal Kowalskiego");
    expect(input.slice(res.spans[3].start, res.spans[3].end)).toBe("Korunni 42a");
  });

  it("matches owner emails including +subaddress without clipping other users", () => {
    const profile = buildEffectiveProfile(null, ["Owner@Example.com"]);
    const input =
      "From: owner@example.com, Alias: OWNER+alza@example.com, Other: coowner@example.com, Vendor: support@shop.cz";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "From: [OWNER_EMAIL], Alias: [OWNER_EMAIL], Other: coowner@example.com, Vendor: support@shop.cz",
    );
    expect(res.count).toBe(2);
  });

  it("matches format-agnostic phones with non-digit boundaries and generic +CC/00CC prefixes", () => {
    const profile = createEmptyProfile();
    profile.owner.phones = ["+420 777 123 456", "+48 501-234-567"];

    const input =
      "CZ: +420 777-123-456, 00420777123456, (777) 123.456; PL: +48501234567; " +
      "OrderID: 9977712345600; Tracking: 123777123456";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "CZ: [OWNER_PHONE], [OWNER_PHONE], [OWNER_PHONE]; PL: [OWNER_PHONE]; " +
        "OrderID: 9977712345600; Tracking: 123777123456",
    );
  });

  it("expands CZ/SK domestic <-> IBAN and PL IBAN <-> 26-digit NRB twins automatically", () => {
    const czIban = computeIban("CZ", "08000000192000145399");
    const skIban = computeIban("SK", "11000000002620123456");
    const plNrb = computeIban("PL", "109010140000071219812874").slice(2);
    const plIban = `PL${plNrb}`;

    const profile = createEmptyProfile();
    profile.owner.bankAccounts = ["19-2000145399/0800", skIban, plIban];

    const input =
      `CZ iban: ${czIban.replace(/(.{4})/g, "$1 ").trim()}; ` +
      `CZ dom: 19-2000145399/0800; ` +
      `SK dom: 2620123456/1100; ` +
      `PL nrb: ${plNrb.slice(0, 2)} ${plNrb.slice(2).match(/.{4}/g)!.join(" ")}; ` +
      `Vendor: 999999/0100`;
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "CZ iban: [OWNER_IBAN]; CZ dom: [OWNER_IBAN]; SK dom: [OWNER_IBAN]; " +
        "PL nrb: [OWNER_IBAN]; Vendor: 999999/0100",
    );
  });

  it("enforces strict card IIN/BIN + Luhn and rejects EAN-13 and IMEI numbers", () => {
    const visa = luhnComplete("411111111111111"); // 16 digits
    const amex = luhnComplete("37828224631000"); // 15 digits
    const ean13 = luhnComplete("590123412345"); // 13 digits starting with 590 (not Visa/MC)
    const imei15 = luhnComplete("35693803564380"); // 15 digits starting with 35 (not Amex)

    const input = `Visa ${visa.match(/.{4}/g)!.join("-")}, Amex ${amex}, EAN ${ean13}, IMEI ${imei15}`;
    const res = anonymizeText(input, createEmptyProfile());

    expect(res.text).toBe(
      `Visa [CARD_1], Amex [CARD_2], EAN ${ean13}, IMEI ${imei15}`,
    );
  });

  it("detects slashed CZ/SK rodné číslo (incl. month 30 and YY<54 9-digit) and rejects slashless", () => {
    // 1995-10-15 male with +20 extension => month 30!
    const rcMonth30 = makeRc10("953015123");
    const rcRem10 = makeRc10("800101001"); // verify helper handles rem === 10 if encountered
    // 9-digit pre-1954 valid RČ
    const rc9 = "520312/123";
    const rc9BadYear = "550312/123";
    const slashlessVarSymbol = "9530151234";

    const input =
      `RC30: ${rcMonth30}, RC2: ${rcRem10}, RC9: ${rc9}, BadYr: ${rc9BadYear}, ` +
      `VS: ${slashlessVarSymbol}, BadDate: 950231/1234`;
    const res = anonymizeText(input, createEmptyProfile());

    expect(res.text).toContain("RC30: [PERSONAL_ID_1]");
    expect(res.text).toContain("RC2: [PERSONAL_ID_2]");
    expect(res.text).toContain("RC9: [PERSONAL_ID_3]");
    expect(res.text).toContain(`BadYr: ${rc9BadYear}`);
    expect(res.text).toContain(`VS: ${slashlessVarSymbol}`);
    expect(res.text).toContain("BadDate: 950231/1234");
  });

  it("detects strict Polish PESEL (1900s/2000s/leap year) and preserves vendor NIP/IČO", () => {
    const pesel1900 = computePesel("9005121234");
    const pesel2000Leap = computePesel("0422291234"); // 2004-02-29
    const badPeselCheck = pesel1900.slice(0, 10) + String((Number(pesel1900[10]) + 1) % 10);
    const badPeselLeap = computePesel("0322291234"); // 2003 not leap year
    const vendorNip = "5260250995";
    const vendorIco = "27082440";

    const input = `P1 ${pesel1900}, P2 ${pesel2000Leap}, Bad ${badPeselCheck}, BadLeap ${badPeselLeap}, NIP ${vendorNip}, IČO ${vendorIco}`;
    const res = anonymizeText(input, createEmptyProfile());

    expect(res.text).toBe(
      `P1 [PERSONAL_ID_1], P2 [PERSONAL_ID_2], Bad ${badPeselCheck}, BadLeap ${badPeselLeap}, NIP ${vendorNip}, IČO ${vendorIco}`,
    );
  });

  it("redacts JWTs and high-confidence secret prefixes", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_xyz";
    const apiKey = "sk_live_1234567890abcdef1234";
    const res = anonymizeText(`jwt=${jwt} key=${apiKey}`, createEmptyProfile());
    expect(res.text).toBe("jwt=[SECRET_1] key=[SECRET_2]");
  });

  it("resolves overlaps priority-first so owner rules beat earlier-starting universal/global rules", () => {
    const profile = createEmptyProfile();
    profile.owner.custom = [{ label: "TOKEN", pattern: "OWNERSECRET1234567890" }];
    profile.globalRules.redactAllEmails = true;
    profile.owner.emails = ["owner@example.com"];

    // Lower-priority universal secret prefix starts 8 chars earlier (sk-proj-) than owner custom rule
    const input = "Use sk-proj-OWNERSECRET1234567890 and mail owner@example.com or vendor@shop.cz";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "Use sk-proj-[OWNER_TOKEN] and mail [OWNER_EMAIL] or [EMAIL_1]",
    );
  });

  it("scrubs URL-encoded owner PII in Markdown and bare URLs while preserving link labels", () => {
    const profile = buildEffectiveProfile(
      {
        ...createEmptyProfile(),
        owner: {
          names: ["Jan Novák"],
          emails: [],
          phones: [],
          addresses: [],
          bankAccounts: [],
          custom: [],
        },
      },
      ["owner@example.com"],
    );

    const input =
      "See [Track order](https://shop.cz/track?email=owner%40example.com&name=Jan+Nov%C3%A1k) " +
      "and [Clean](https://shop.cz/order/123) and broken https://shop.cz/%ZZ%20test";
    const res = anonymizeText(input, profile);

    expect(res.text).toBe(
      "See [Track order]([REDACTED_URL]) and [Clean](https://shop.cz/order/123) and broken https://shop.cz/%ZZ%20test",
    );
  });

  it("keeps placeholder numbering consistent across calls using AnonymizerContext", () => {
    const ctx = createAnonymizerContext();
    const visa = luhnComplete("411111111111111");
    const r1 = anonymizeText(`First ${visa}`, createEmptyProfile(), ctx);
    const r2 = anonymizeText(`Again ${visa}`, createEmptyProfile(), ctx);
    expect(r1.text).toBe("First [CARD_1]");
    expect(r2.text).toBe("Again [CARD_1]");
  });

  it("validates profiles strictly and flags 3-char wildcard stems", () => {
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
      globalRules: {
        redactAllEmails: false,
        redactAllPhones: false,
        redactAllBankAccounts: false,
      },
    });
    expect(bad.ok).toBe(false);

    const ok = validateAnonymizerProfile({
      v: 1,
      owner: {
        names: ["Nov* Novák*"],
        emails: ["Owner@Example.com"],
        phones: ["+420 777 123 456"],
        addresses: [],
        bankAccounts: [],
        custom: [{ label: "ico", pattern: "12345678" }],
      },
      globalRules: {
        redactAllEmails: false,
        redactAllPhones: false,
        redactAllBankAccounts: false,
      },
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.profile.owner.emails).toEqual(["owner@example.com"]);
      expect(ok.profile.owner.custom[0].label).toBe("ICO");
      expect(findShortWildcardStems(ok.profile)).toEqual(["Nov*"]);
      expect(ANONYMIZER_LIMITS.MAX_TOTAL_ENTRIES).toBe(200);
    }
  });

  it("applies optional global bank account detector for CZ/SK domestic, IBAN, and PL NRB", () => {
    const plNrb = computeIban("PL", "109010140000071219812874").slice(2);
    const czIban = computeIban("CZ", "08000000192000145399");
    const profile = createEmptyProfile();
    profile.globalRules.redactAllBankAccounts = true;

    const input = `IBAN ${czIban}, CZ 123456/0100, NRB ${plNrb}`;
    const res = anonymizeText(input, profile);
    expect(res.text).toBe("IBAN [IBAN_1], CZ [BANK_ACCOUNT_1], NRB [BANK_ACCOUNT_2]");
  });

  it("runs linearly on 50 KB adversarial input without ReDoS stalls", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["Jan* Novák*"];
    profile.owner.phones = ["+420 777 123 456"];
    profile.owner.bankAccounts = ["19-2000145399/0800"];
    const adversarial = "a".repeat(20_000) + " 1234567890".repeat(3_000);
    const start = Date.now();
    const res = anonymizeText(adversarial, profile);
    expect(Date.now() - start).toBeLessThan(1000);
    expect(res.count).toBe(0);
  });

  it("matches prefixed CZ/SK domestic <-> IBAN twins regardless of hyphens or zero-padding", () => {
    const czPrefixedIban = computeIban("CZ", "08000000192000145399");
    const skPrefixedIban = computeIban("SK", "09000000192000145399");

    const fromCzIban = createEmptyProfile();
    fromCzIban.owner.bankAccounts = [czPrefixedIban];
    const r1 = anonymizeText(
      "Pay 19-2000145399/0800 or 000019-2000145399/0800 or 19 2000145399/0800.",
      fromCzIban,
    );
    expect(r1.text).toBe("Pay [OWNER_IBAN] or [OWNER_IBAN] or [OWNER_IBAN].");

    const fromSkDom = createEmptyProfile();
    fromSkDom.owner.bankAccounts = ["19-2000145399/0900"];
    const r2 = anonymizeText(
      `Transfer to ${skPrefixedIban} or 000019-2000145399/0900.`,
      fromSkDom,
    );
    expect(r2.text).toBe("Transfer to [OWNER_IBAN] or [OWNER_IBAN].");
  });

  it("scrubs URLs with literal '+' subaddresses and '+CC' phones as well as '+'-as-space names", () => {
    const profile = createEmptyProfile();
    profile.owner.names = ["Jan* Novák*"];
    profile.owner.emails = ["owner@example.com"];
    profile.owner.phones = ["+420 777 123 456"];

    const input =
      "[Sub](https://shop.example/go?email=owner+alza%40example.com) " +
      "[Tel](https://shop.example/go?phone=+420777123456) " +
      "[Name](https://shop.example/go?name=Jan+Nov%C3%A1k) " +
      "[Clean](https://shop.example/item/123)";
    const res = anonymizeText(input, profile);
    expect(res.text).toBe(
      "[Sub]([REDACTED_URL]) [Tel]([REDACTED_URL]) [Name]([REDACTED_URL]) [Clean](https://shop.example/item/123)",
    );
  });

  it("scrubs URLs containing auth, OTP, or high-entropy token query params while preserving clean URLs", () => {
    const profile = createEmptyProfile();
    const input =
      "[LI](https://www.linkedin.com/comm/jobs/view/4507054171/?otpToken=MGYxZTRkODQyNDU3OWYy) " +
      "[Mid](https://www.linkedin.com/comm/feed/?midToken=AQG2w7ILS_im5A&midSig=17mXG9hy) " +
      "Bare https://app.example/magic?access_token=abcd1234efgh5678 " +
      "Magic https://app.example/login?magic_token=9876543210abcdef " +
      "Generic https://app.example/dl?token=a1b2c3d4e5f6g7h8 " +
      "Sig https://app.example/dl?sig=abcdefghijklmnopqrstuvwxyz " +
      "Clean1 https://www.linkedin.com/comm/jobs/view/4507054171/ " +
      "Clean2 https://shop.cz/order?id=42&keywords=ai+engineer&lang=en " +
      "Clean3 https://example.com/x?token=short";
    const res = anonymizeText(input, profile);
    expect(res.text).toBe(
      "[LI]([REDACTED_URL]) " +
        "[Mid]([REDACTED_URL]) " +
        "Bare [REDACTED_URL] " +
        "Magic [REDACTED_URL] " +
        "Generic [REDACTED_URL] " +
        "Sig [REDACTED_URL] " +
        "Clean1 https://www.linkedin.com/comm/jobs/view/4507054171/ " +
        "Clean2 https://shop.cz/order?id=42&keywords=ai+engineer&lang=en " +
        "Clean3 https://example.com/x?token=short",
    );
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
