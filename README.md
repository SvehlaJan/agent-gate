# agent-gate

**A curated mail drop and human-approved, zero-knowledge vault for AI agents on Cloudflare Workers.**

Forward an email to `inbox@` and your agents can read and act on it over MCP (job alerts, newsletters, bookings, calendar invites). Forward it to `vault@` and it is encrypted to a key only your browser can unlock; an agent receives it only after you explicitly pick it on an approval page. Tags ride along in the address: `vault+tax+invoice@your.domain`.

```text
 you ──forward──► inbox@ / vault@[+tags] ──► Cloudflare Worker + SQLite DO + R2 (ciphertext)
                                                  ▲             │ "agent X requests vault [tax]"
                        MCP (bearer token) ───────┘             ▼
                   AI agents (Claude Code, …)             your phone: unlock → pick → approve
```

---

## Why This Exists

AI agents become far more useful when they have access to your real-world context — invoices, bookings, receipts, and personal documents — but standard integrations force a bad trade-off:

- **Giving an agent IMAP credentials or Gmail OAuth** exposes your entire mailbox, puts sensitive subjects and personal history directly in front of a semi-trusted agent host, and turns every inbound third-party email into an unapproved prompt-injection vector.
- **Putting every email behind manual approval** creates constant friction for low-sensitivity mail like newsletters, flight confirmations, or calendar invites.

`agent-gate` addresses this by **curating what enters** (you only forward what you want available) and **splitting data by sensitivity**:

| Collection | Typical contents | Agent access | Encryption at rest |
|---|---|---|---|
| **`inbox`** | Newsletters, job alerts, bookings, receipts, `.ics` invites | List, filter, and read freely over MCP | Server-held symmetric key (`INBOX_KEY`, AES-256-GCM) |
| **`vault`** | Invoices, private mail; later uploaded medical, finance, and tax documents | **Only items you pick, per request** (agents see tag names & counts only) | Browser-held RSA-OAEP keypair wrapping per-item AES-256-GCM keys |

---

## How It Works (End-to-End)

1. **Ingest:** You forward a PDF invoice from your mailbox to `vault+tax+invoice@your.domain`. The stateless Worker streams only the first 64 KB of headers, verifies Cloudflare's authentication headers *by position* plus `To` matching (blocking third-party DKIM replay) and `Message-ID` deduplication, parses MIME with `postal-mime`, generates a random per-item AES-256-GCM key, seals the summary, body, and attachment blob (stored in Cloudflare R2 behind a swappable `BlobStore` interface), and wraps the item key to your vault public key.
2. **Discovery without metadata leaks:** An agent calls `tags_list` over Streamable HTTP MCP and sees `{ vault: { total: 12, tags: { tax: 4, invoice: 7 } } }` — never subjects, senders, or filenames.
3. **Request:** The agent calls `vault_request({ reason: "Extract totals for Q4 taxes", tags: ["tax"] })`. `GateDO` persists a 15-minute pending request and sends a minimal Telegram ping containing only the agent ID, tags, and approve URL — never the agent-written `reason` or any email metadata.
4. **Unlock & pick:** You open the link on your phone, autofill your passphrase from a password manager (`PBKDF2-SHA256` 600k → `HKDF` → `authKey` + `wrapKey`), unwrap the private key locally in browser memory, decrypt item summaries, preview text if needed, and check the exact items to release.
5. **Tamper-proof release:** Your browser submits `{ id, itemKey }` — **keys, not plaintext** — so nobody with a stolen session token can forge content. `GateDO` verifies the AES-GCM tag, holds the decrypted text and 32-byte item key in RAM only (≤ 5 min, shrunk to a 30 s redelivery grace window after first read), and wakes the agent's long-poll.
6. **Attachment delivery:** Small text attachments (`.ics`, `.txt`, `.csv`) arrive inline; binary attachments (`.pdf`, images, `.eml`) arrive as strictly single-use, 3-minute capability URLs (`GET /d/:token`, `CSP: default-src 'none'; sandbox`) that burn atomically on first `GET` so agents can `curl` files without exposing their bearer token.

---

## Key Engineering Choices

- **Minimal, boring stack:** One Cloudflare Worker, one SQLite Durable Object (`GateDO`), Cloudflare R2 behind a thin `BlobStore` interface (`src/blobs.ts`), vanilla HTML/CSS/JS UI served directly from the Worker under strict CSP (no cookies, no Web Storage, no `innerHTML`), and **one runtime npm dependency** (`postal-mime`).
- **Fail-closed ingest:** Every failure rejects via `message.setReject`; nothing is silently truncated. Oversize limits (`15 MB` raw, `10 MB` attachment, `2 MB` body) are checked fail-fast after sender auth (still before buffering the body) and trigger throttled Telegram alerts with sizes so ceilings can be tuned from real evidence.
- **Strict observability hygiene:** Allowlist-only JSON logging (`src/log.ts`) with `[observability.logs] invocation_logs = false` so bodies, subjects, addresses, filenames, tokens, and raw IPs never enter logs.
- **Deploy boundary:** Code and tests run on a semi-trusted Agent Host with zero Cloudflare credentials; deploys run only from a separate Operator Machine after diff, lockfile, and `node_modules` review using ephemeral password-manager-injected API tokens ([ADR-0012](docs/adr/0012-deploy-boundary-and-supply-chain.md)).

---

## Trade-offs & Non-Goals

An objective security boundary means stating what the system **does not** protect against:

- **Cloudflare is the active trust anchor.** Cloudflare terminates TLS, serves the browser JS, and sees forwarded emails in plaintext as they arrive at `email()` and transiently during approved release. Zero-knowledge protects *unreleased vault data at rest* against passive storage, backup, or 30-day Durable Object point-in-time-recovery leaks — and becomes end-to-end zero-knowledge on ingest once browser-encrypted document uploads land ([ADR-0005](docs/adr/0005-zero-knowledge-vault-server-key-inbox.md), [ADR-0011](docs/adr/0011-platform-retention-and-logging-limits.md)).
- **Approval is a disclosure decision.** Once released, content belongs to the agent, its LLM provider, and its local transcripts. Because coding agents already have shell and internet access, `agent-gate` does not claim to prevent exfiltration after approval ([ADR-0010](docs/adr/0010-approval-is-disclosure.md)).
- **Personal single-owner scale.** Designed for one owner, a few agents, and < 5 GB of data (~ \$5/mo on Workers Paid + \$0 within R2's 10 GB free tier), not multi-tenant SaaS. Vault search is client-side over paginated 200-item batches.

---

## Empirical Validation & Design Evolution

Before writing production code, the riskiest assumptions were tested live against Cloudflare Email Routing ([spikes/email-auth/README.md](spikes/email-auth/README.md)):

- **Confirmed a real spoof bypass:** Cloudflare delivers `dmarc=fail` spoofs to Email Workers when the sender domain uses `p=quarantine`, and `message.headers.get("authentication-results")` concatenates duplicate fields — causing naive `.includes("dmarc=pass")` checks to accept attacker-injected headers. This drove the position-anchored RFC 5322 tokenizer + `To` + `Message-ID` design ([ADR-0003](docs/adr/0003-sender-verification-by-header-position.md)).
- **Measured real CPU ceilings:** Live Workers logs measured `21 ms` CPU for a 104 KB HTML newsletter (exceeding Workers Free's 10 ms cap), driving the switch to Workers Paid instead of moving untrusted MIME parsing into the zero-knowledge browser ([ADR-0002](docs/adr/0002-workers-paid-parse-at-ingest.md)).
- **Cut complexity deliberately:** See [docs/adr/README.md](docs/adr/README.md#removed-from-the-first-spec-dead-ends) for the full list of features and abstractions intentionally removed after design and security reviews (e.g., vault listing, plaintext approval submits, Telegram subject defanging, and MVP Backblaze B2 SigV4 signing).

---

## Status & Roadmap

**Current status:** Architecture complete, live ingest spike passed ([evidence](spikes/email-auth/README.md)), MVP implementation starting ([build plan](docs/MVP_PLAN.md)).

- **MVP (Phases 1–3):** Authenticated `inbox` & `vault` email ingest, R2 sealed attachments (`BlobStore`), Streamable HTTP MCP server (`tags_list`, `inbox_list`, `inbox_read`, `vault_request`, `vault_result`), single-use `/d/:token` downloads, zero-knowledge `/setup`, `/approve/:id`, and `/items` web UI, Kill Switch, minimal Telegram pings + throttled error alerts.
- **Planned post-MVP features** (full prioritized list in [MVP_PLAN.md](docs/MVP_PLAN.md#backlog-post-mvp)):
  - **Browser-encrypted document uploads** straight through the Worker to R2 (keeping `connect-src 'self'` CSP; true zero-knowledge even at ingest for medical, finance, and tax PDFs) + **browser-side PDF preview** on `/approve/:id`.
  - **Configurable S3 / Backblaze B2 `BlobStore` adapter** for multi-cloud separation or storage past R2's 10 GB free tier.
  - **Human-executed outbound actions** (one-tap `mailto:` replies and `.ics` calendar links proposed by agents, never auto-sent).
  - **Non-shell MCP attachment support** (capped `attachment_read` base64 tool for clients like Claude Desktop) and **MCP Tasks / SSE progress** once client support matures.
  - **Operational & auth upgrades:** catch-all typo/attack reporting, tag editing, inbox retention policies, sensitive-tag model restrictions (e.g. `medical` → local/private model), alternative notifiers (Web Push, ntfy), passphrase rotation, and Passkey/PRF unlock.

---

## Documentation

| Document | Purpose |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Complete system spec: threat model, ingest verification, cryptography, SQLite/R2 storage, MCP contract, approval flow, HTTP security, limits |
| [docs/adr/README.md](docs/adr/README.md) | 13 Architecture Decision Records (with considered alternatives & consequences) + dead ends cut during review |
| [spikes/email-auth/README.md](spikes/email-auth/README.md) | Live Cloudflare Email Routing spoof tests, header-order evidence, and CPU benchmarks |
| [docs/MVP_PLAN.md](docs/MVP_PLAN.md) | Phased build order, unit/integration verification checklists, and tiered post-MVP roadmap |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Self-hosting guide, running cost breakdown, local zero-cloud dev setup, and Operator Machine deploy runbook |
| [CONTEXT.md](CONTEXT.md) | Ubiquitous domain glossary |
| [AGENTS.md](AGENTS.md) | Hard security invariants and engineering rules for AI coding agents working on this repo |

---

## Disclaimer

This is a personal project. The views, code, and opinions expressed here are my own and do not represent those of my current or past employers.

## License

[MIT](LICENSE)
