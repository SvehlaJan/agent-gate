# Sender verification by Cloudflare header position

An email is accepted only if the **first** `Authentication-Results` **and** the first `ARC-Authentication-Results` field are Cloudflare's (`mx.cloudflare.net`, ARC `i >= 1`), both carry **exactly one** `dmarc=` clause reading `dmarc=pass` for the From domain (parsed with an RFC 5322 tokenizer handling nested comments and quoted strings), **only Cloudflare trace fields** (`received`, `arc-seal`, `arc-message-signature`, `arc-authentication-results`, `received-spf`) precede them, there is exactly one `From` (no obsolete whitespace before `:`) containing one allowed address, exactly one `To` (no obsolete whitespace before `:`) containing the exact `message.to` address, and a non-empty `Message-ID` — all three cross-checked against `postal-mime`'s parsed values. Duplicate `Message-ID`s per collection are rejected via an irreversible `HMAC-SHA256` hash (`UNIQUE(message_id_hmac)`). Verification runs after streaming only the first 64 KB of headers, before buffering the message body. Anything else is rejected (fail closed).

**Why:** the spike showed that Cloudflare **delivers spoofs to the Worker** (it labels them `dmarc=fail` but doesn't block them when the sender's policy is `quarantine`), so this check is the only barrier. Injected headers can claim `mx.cloudflare.net`; only their position gives them away. Cloudflare prepends its block before all sender headers, consistently across every run. Requiring both AR and ARC, by position, also fails closed if Cloudflare ever stops adding one of them (workerd#6740 reported a missing AR for some users). Accepting `i >= 1` (rather than hardcoding `i=1`) avoids falsely rejecting legitimate mail that already carries an upstream ARC chain per RFC 8617, without weakening the position anchor.

**Why `To` + `Message-ID` dedup are required:** DMARC/DKIM does not sign the SMTP envelope `RCPT TO`. Without checking `To` against `message.to`, any third party who ever received a DKIM-signed email from an `ALLOWED_SENDERS` address (e.g. a reply quoting attacker-crafted prompt injection) could replay that raw email directly to `inbox@` or `vault@` over port 25 and pass Cloudflare's `dmarc=pass` check. Because providers like Proton sign `To` under DKIM, requiring `To` to contain `message.to` blocks third-party DKIM replay completely; HMAC `Message-ID` deduplication blocks retries and replays of already-forwarded mail without storing plaintext `Message-ID`s.

**Threat framing:** spoofing is a *write-only* attack. A forged email can plant junk or prompt-injection text but cannot read anything. Inbox content is untrusted by nature, and every vault item passes the Approver's eyes before release ([0006](./0006-human-picks-vault-items.md)). Stronger cryptographic checks therefore buy little.

## Considered Options

| Option | Verdict |
|---|---|
| `message.headers.get("authentication-results").includes("dmarc=pass")` | ❌ **Proven exploitable** in the live spike: it joins duplicate fields, so the joined value contained the attacker's `dmarc=pass` |
| Trust any `Authentication-Results` whose authserv-id is `mx.cloudflare.net` | ❌ Spoofable; the spike injected exactly that |
| Check `From` + `dmarc=pass` without checking `To` | ❌ Vulnerable to **DKIM replay**: any third party who ever received a DKIM-signed email from an `ALLOWED_SENDERS` address could replay it over port 25 to `inbox@` or `vault@` |
| `Date` freshness window (e.g. reject > 48 h old) instead of `Message-ID` dedup | Brittle against legitimate mail-queue delays and clock skew; `To` matching + `Message-ID` HMAC dedup blocks replay cleanly without false rejects |
| Secret recipient address (`vault-k3x9q2@…`) | ❌ Static obscurity; leaks through sent folders |
| Verify the provider's DKIM ourselves (DNS lookups, body hash) | Independent of Cloudflare, but ~200 lines for a write-only threat. Backlog |
| Verify Cloudflare's ARC seal cryptographically | Same trade-off as DKIM. Backlog |
| Quarantine new items until the owner accepts them | Daily friction on inbox; redundant for vault |

## Consequences

- Relies on Cloudflare prepending its trace + authentication block ahead of sender headers. If Cloudflare ever changes header order or introduces a new prefix header, ingest **fails closed** (bouncing the owner's forward back to their mailbox) and logs sanitized `headerNames` only (never values) so the change is immediately diagnosable.
- Re-forwarding an email from Proton (e.g. after fixing a typo or deleting an item) generates a fresh `Message-ID`, so `UNIQUE(message_id_hmac)` blocks retries/replays without blocking intentional re-forwards.
- BCCing `inbox@` or `vault@` is unsupported by design because `message.to` must appear in `To`.
