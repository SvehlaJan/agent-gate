# Deploying agent-gate

How to run your own instance. Personal values (domain, addresses, hostnames) live in a gitignored `private/` overlay, and your production `wrangler.prod.toml` stays **Operator-Machine-only** — never synced from or writable by an Agent Host.

## 0. Prerequisites & Running Cost

- **Estimated running cost:** **~ \$5/month** plus your domain registration fee (Workers Paid \$5/mo + Durable Objects included free allotment + Cloudflare R2 10 GB / 1M writes / 10M reads free tier at \$0 + Cloudflare Email Routing at \$0).
- A Cloudflare account on **Workers Paid** (\$5/mo; the Free 10 ms CPU limit is too small for MIME parsing, see [ADR-0002](./adr/0002-workers-paid-parse-at-ingest.md)).
- A **dedicated domain** on Cloudflare that doesn't already receive mail: Email Routing replaces the zone's MX records.
- A **Cloudflare R2** bucket (10 GB/mo free tier, \$0 egress) for ciphertext-only attachments:
  - Create the bucket with the **EU (`eu`)** jurisdiction (matching `DO_LOCATION_HINT = "weur"`; jurisdiction cannot be changed after creation).
  - R2 keeps no hidden object versions on delete and uses a native Worker binding (`BLOBS`) — zero storage credentials required.
- **Workers AI binding (`AI`):** used solely for `env.AI.toMarkdown()` text-layer extraction on born-digital documents (PDF/Office/XML/HTML) with `images: { convert: false }` — images are skipped completely, adding \$0 in normal personal use.
- A trusted **Operator Machine** with a pinned global Wrangler: `npm i -g wrangler@<version>` ([ADR-0012](./adr/0012-deploy-boundary-and-supply-chain.md)).
- A **scoped Cloudflare API Token** stored in your password manager (e.g. 1Password, injected ephemerally via `op run` / `op read`) rather than persistent `wrangler login` on disk — especially important if you also run AI agents on the Operator Machine. Minimal permissions: Account `Workers Scripts: Edit`, Account `Workers R2 Storage: Edit` (for binding validation/bucket ops if needed), Zone `Workers Routes: Edit` (plus `Email Routing Rules: Edit` if managing rules via API).
- A mail provider whose forwards pass DMARC with aligned DKIM (e.g. Proton, Fastmail, Gmail).

## 1. Private overlay & Operator-Machine config

```bash
git clone <your-private-repo-url> private        # inside the agent-gate checkout
git config --local core.hooksPath .githooks
```

- **`private/.leak-patterns`:** case-insensitive regexes (your domain, hostnames, addresses). The pre-commit hook blocks public commits that match them, or that stage `private/`, `.dev.vars` or `.env*`.
- **`private/AGENTS.md`, `private/DEPLOY_RUNBOOK.md`:** your environment and runbook, read by coding agents.
- **`wrangler.prod.toml` (Operator Machine ONLY — gitignored in `private/`, never tracked/pulled from the Agent Host):** keep bindings and migrations in sync with the root `wrangler.toml`:

```toml
name = "agent-gate"
main = "../src/index.ts"
compatibility_date = "2026-11-28"
workers_dev = false
preview_urls = false
routes = [{ pattern = "gate.example.com", custom_domain = true }]

[[durable_objects.bindings]]
name = "GATE_DO"
class_name = "GateDO"

[[r2_buckets]]
binding = "BLOBS"
bucket_name = "your-agent-gate-blobs"
jurisdiction = "eu"   # must match the bucket's jurisdiction; omitting creates a default-jurisdiction bucket

[ai]
binding = "AI"        # born-digital toMarkdown() only (images: { convert: false }; no images sent to vision AI)

[[migrations]]
tag = "v1"
new_sqlite_classes = ["GateDO"]

[observability]
enabled = true
head_sampling_rate = 1

[observability.logs]
invocation_logs = false   # Cloudflare's own request logs would bypass the allowlist (ADR-0011)

[vars]
PUBLIC_BASE_URL = "https://gate.example.com"
DO_LOCATION_HINT = "weur"
MAX_RAW_EMAIL_BYTES = "15728640"
NOTIFY_ON_ERRORS = "true"
LOG_ENABLED = "true"
```

## 2. Deploy (Operator Machine only)

Run deploys from a clean shell (`zsh -f` with absolute binary paths if the Operator Machine also runs local agents), review every change from the Agent Host, verify `postal-mime` is the sole installed runtime package, and inject `CLOUDFLARE_API_TOKEN` ephemerally for the deploy command only:

```bash
/usr/bin/git fetch
/usr/bin/git log -p deployed..origin/<branch>    # review every change since the last deploy
# verify package-lock.json resolves postal-mime from https://registry.npmjs.org/postal-mime/-/
/usr/bin/git merge --ff-only origin/<branch>
npm ci --omit=dev --ignore-scripts               # bundles postal-mime only; no dev tooling
ls node_modules                                  # confirm ONLY postal-mime is present
CLOUDFLARE_API_TOKEN="$(op read 'op://Private/Cloudflare agent-gate/token')" \
  CLOUDFLARE_ACCOUNT_ID="<account-id>" \
  wrangler deploy -c private/wrangler.prod.toml  # global pinned wrangler, never npx
/usr/bin/git tag -f deployed
```

`custom_domain = true` creates the DNS record and certificate for `gate.example.com`.

## 3. Email Routing

1. Dashboard → **Email Service → Email Routing → Onboard Domain**; accept the MX and SPF records.
2. **Routing rules:** `inbox@example.com` → **Send to a Worker** → `agent-gate`; `vault@example.com` → same Worker; **catch-all → Drop**.
3. Tags need no setup: `vault+tax+invoice@` reaches the `vault@` rule with the full recipient (verified live).
4. Recommended: TXT `_dmarc.example.com` = `v=DMARC1; p=reject` (the domain never sends mail).

## 4. Secrets (Operator Machine only)

Run with `CLOUDFLARE_API_TOKEN` injected ephemerally (e.g. via `op run`):

```bash
C="-c private/wrangler.prod.toml"
wrangler secret put ALLOWED_SENDERS $C     # you@provider.example[,other@…]
wrangler secret put AGENT_TOKENS_JSON $C   # {"vps-claude":"<hex32>","mac-claude":"<hex32>"}
wrangler secret put INBOX_KEY $C           # openssl rand -base64 32
wrangler secret put SESSION_SECRET $C      # openssl rand -hex 32
wrangler secret put TELEGRAM_BOT_TOKEN $C
wrangler secret put TELEGRAM_CHAT_ID $C
wrangler secret put SETUP_TOKEN $C         # temporary: openssl rand -hex 24
```

## 5. One-time setup

1. Open `https://gate.example.com/setup` (returns `503` until `SETUP_TOKEN` is set).
2. Paste `SETUP_TOKEN` into its own field; let your password manager **generate and save** the passphrase (username `gate`).
3. Submit. The browser generates the Vault Key, wraps it, and uploads only the public key, the wrapped private key, the KDF parameters and the auth hash.
4. **Verify unlock before deleting `SETUP_TOKEN`:** open `https://gate.example.com/items` on both your laptop and your phone, confirm password-manager autofill unlocks cleanly, and confirm the page renders.
5. Delete `SETUP_TOKEN` (`wrangler secret delete SETUP_TOKEN $C`) and confirm `https://gate.example.com/setup` returns `403`.
6. Configure your personal PII anonymizer profile on `/items` → **Privacy** (`P`): add names/stems, phones, addresses, bank accounts/IBANs, and any slashless IDs/personal tax IDs, test in the live scratchpad, and save. (`ALLOWED_SENDERS` are auto-seeded automatically.)
7. Mobile: disable your chat app's in-app browser so approve links open in the browser that has your password manager.

## 6. Connect agents

Give each agent (and each host — e.g. VPS vs. laptop) its own distinct token:

```bash
claude mcp add --transport http agent-gate https://gate.example.com/mcp \
  --header "Authorization: Bearer <agent-token>"
```

```json
{ "mcpServers": { "agent-gate": { "type": "http", "url": "https://gate.example.com/mcp",
  "headers": { "Authorization": "Bearer <agent-token>" } } } }
```

## 7. Operations

- **Logs:** Workers & Pages → `agent-gate` → Logs (allowlisted JSON only). Email Routing → Activity Log for bounces.
- **Kill Switch:** on the `/items` page (works from your phone; immediately blocks MCP, wakes active waits, and invalidates live download URLs).
- **Revoke an agent:** remove its entry from `AGENT_TOKENS_JSON` and `wrangler secret put` the new map.
- **Lost passphrase:** vault items and their R2 attachment blobs are unrecoverable by design; the originals remain in your mailbox. Reset by clearing DO data and the R2 bucket's `vault/` prefix, setting `SETUP_TOKEN`, and running `/setup` again.
- **Rotating `INBOX_KEY`:** existing inbox items, inbox R2 blobs, and the sealed `anonymizer_profile_json` become unreadable; delete inbox items first (they're copies) and re-save your PII profile on `/items` → **Privacy**.

## 8. Local Development (Zero Cloud Credentials)

Once Phase 1 lands, the full pipeline can be exercised locally without a Cloudflare account, R2 credentials, or a real Telegram bot:

1. Start the local Telegram mock (`node scripts/dev-mocks.mjs` on `127.0.0.1:9000`, printing clickable approve URLs and alerts to stdout).
2. Start `wrangler dev` (Miniflare natively emulates the SQLite Durable Object and `BLOBS` R2 binding; configure local secrets and `TELEGRAM_API_BASE=http://127.0.0.1:9000/telegram` in the gitignored `.dev.vars`).
3. Inject realistic Cloudflare-prefixed RFC 5322 email fixtures (newsletter, HTML-only forward, `.ics`, PDF invoice, spoof, DKIM replay) via `node scripts/dev-send-email.mjs`, then exercise `/mcp`, `/approve/:id`, and `/d/:token` against `http://127.0.0.1:3000`.
