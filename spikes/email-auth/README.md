# Spike: Email Routing → Worker authentication headers

Throwaway check before Phase 1. The ingest design trusts the **first** `Authentication-Results`
field that Cloudflare prepends (`mx.cloudflare.net`). Cloudflare documents it, but
[workerd#6740](https://github.com/cloudflare/workerd/issues/6740) reports it missing on Worker delivery.
This spike answers, with real mail:

1. Is `Authentication-Results: mx.cloudflare.net; ...` present, and is it the first field?
2. Does a forward from the allowed sender show `dmarc=pass`?
3. Does an unauthenticated spoof of the allowed sender reach the Worker at all (sender domain has `p=quarantine`)?
4. If a sender injects its own `Authentication-Results`, does Cloudflare's still come first?
5. **Free-plan CPU headroom:** does `postal-mime` parse real forwards (newsletter, LinkedIn alert, invoice with PDF)
   within the Workers Free 10 ms CPU limit? Read `cpuTime` / `outcome` per invocation in Workers Logs
   (`exceededCpu` = too heavy for Free).

## Run (trusted operator machine only — Deploy Boundary)

1. Enable Email Routing on the zone (replaces any apex MX records) and deploy the spike:
   ```bash
   cd spikes/email-auth
   npm install --ignore-scripts   # postal-mime 4.2.1 only (zero deps); resolve it yourself, no agent-written lockfile
   npx wrangler@4 deploy
   ```
2. Dashboard → Email → Email Routing → Routing rules: `spike@<your-domain>` → **Send to a Worker** → `agent-gate-spike`.
3. Start logs: `npx wrangler tail agent-gate-spike --format json`
4. Test cases:
   - **A. Real forward:** forward any harmless email from the allowed sender to `spike@<your-domain>`.
     You get a bounce ("agent-gate spike: headers logged") — expected.
   - **A2. CPU samples:** also forward a LinkedIn job alert, an HTML newsletter, and an invoice with a PDF attachment.
   - **B. Plain send** from a different provider (e.g. Gmail) — shows a non-allowed sender's results.
   - **C. Spoofs:** run `spoof-test.py` (direct-MX mode needs outbound port 25; works from the agent host,
     sends only to your own domain): `python3 spoof-test.py --to spike@<your-domain> --from-hdr <allowed-sender>`
5. Save the `wrangler tail` JSON lines (they hold header names, auth results and domains only).
6. Clean up: delete the routing rule, then `npx wrangler delete agent-gate-spike`.

## Pass criteria

| Case | Expected |
|---|---|
| A | `authResultsFirst` starts with `Authentication-Results: mx.cloudflare.net` and contains `dmarc=pass` |
| B | first field is Cloudflare's; `dmarc` reflects the sending domain |
| C plain | rejected by Cloudflare before the Worker (no `agent-gate spike` text in the SMTP reply), or Worker log shows `dmarc=fail` |
| C injected | either rejected before the Worker, or Cloudflare's field is first and the injected one is in `authResultsRest` |
| A2 | `email-parse` line logged and invocation `cpuTime` comfortably < 10 ms (no `exceededCpu`); otherwise plan for Workers Paid or raw-MIME storage |

If A has no `Authentication-Results`, the sender check cannot rely on it: stop and redesign ingestion before Phase 1.

## Results (2026-12-22, Workers Free, wrangler 4.176)

**Verdict: PASS. Ingestion design holds** (workerd#6740 did not reproduce).

| Case | Observed |
|---|---|
| A (real forwards × 3) | First `Authentication-Results` is `mx.cloudflare.net; dkim=pass header.d=<provider>; dmarc=pass header.from=<provider>`; the first `ARC-Authentication-Results: i=1; mx.cloudflare.net` carries the same verdict |
| C plain | Delivered to the Worker anyway (sender domain policy is `quarantine`, not `reject`), first AR says `dmarc=fail (policy not aligned)` |
| C injected / comment | Injected AR (even claiming authserv-id `mx.cloudflare.net`) lands in `authResultsRest`; Cloudflare's stays first |
| Plus-addressing | `spike+test@` is delivered to the `spike@` rule; `rcptTo` keeps the `+test` suffix (usable for tags) |

Key takeaways:

- **Cloudflare does not block spoofs**; the Worker check is the only barrier.
- **Position, not authserv-id, is the trust anchor**: injected headers can claim `mx.cloudflare.net`.
- **`message.headers.get("authentication-results")` joins all fields** (`"…dmarc=fail…, mx.cloudflare.net; …dmarc=pass"`); a naive `.includes("dmarc=pass")` accepts the spoof.
- **Header layout** (stable across all runs): Cloudflare prepends `received`, `arc-seal`, `arc-message-signature`, `arc-authentication-results`, `received-spf`, `authentication-results`, `x-cf-spamh-score`; sender headers follow. Adopted check ("Option A", fail-closed): the first `Authentication-Results` **and** first `ARC-Authentication-Results` must both be `mx.cloudflare.net` with `dmarc=pass`, and only `received` / `arc-*` / `received-spf` may precede them.

CPU (`cpuTime`, includes `postal-mime` parse plus spike overhead):

| Message | rawSize | cpuTime |
|---|---|---|
| tiny spoof tests | ~3 KB | 5–11 ms (11 = cold start) |
| newsletter | 17 KB | 9 ms |
| HTML newsletter | 104 KB | **21 ms** |
| invoice + 85 KB PDF | 137 KB | 10 ms |

Parsing at ingest exceeds the Workers Free 10 ms cap on ordinary newsletters → **decision: Workers Paid for MVP** ([ADR-0002](../../docs/adr/0002-workers-paid-parse-at-ingest.md)). A local Node benchmark showed `postal-mime` at ~17 ms for a 300 KB PDF mail and ~105 ms for a 2 MB PDF mail, while sealing raw bytes is mostly native crypto. ("Seal raw now, parse in browser later" was considered as a Free-plan fallback and subsequently rejected on security grounds in ADR-0002 to keep untrusted MIME parsing out of the browser realm holding the unwrapped Vault Private Key.)
