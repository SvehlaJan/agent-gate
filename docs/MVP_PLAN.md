# agent-gate — MVP Plan

Build the thinnest end-to-end path first, deploy it, use it, and harden where real use shows a need. Coding and tests run on the Agent Host with no Cloudflare or external storage credentials. Deploys go through the Operator Machine only ([DEPLOY.md](./DEPLOY.md)). Behaviour is specified in [ARCHITECTURE.md](./ARCHITECTURE.md); section numbers below (§) refer to it.

| Phase | Scope | Key verification milestone | Status |
|---|---|---|---|
| **Phase 0** | Live Cloudflare Email Routing & CPU spike | Spoof bypass reproduced; header order & CPU measured | ✅ Done (2026-12-22) |
| **Phase 1** | Walking skeleton (`inbox` + R2 attachments + MCP + `/d/:token`) | Real newsletter, `.ics`, PDF & 8–10 MB benchmark read by agents | ✅ Done (2026-12-23) |
| **Phase 2** | Zero-knowledge `vault` (`/setup`, `/approve/:id`, Telegram, long-poll) | Phone unlock → pick PDF invoice → agent downloads once; 4-min keepalive check | ✅ Done (2026-12-24) |
| **Phase 3** | Operations (`/items`, Kill Switch, throttled error alerts) | Delete-order verified; Kill Switch wakes waits & revokes live URLs | ✅ Done (2026-12-24) |
| **Phase 4** | Triage, `forwarded_date`, bulk APIs & Option A Raycast Split Inspector UI | Forwarded dates overlaid, `bulk-delete` safe, Split Inspector + keyboard triage verified | ✅ Implemented (2026-12-25) |
| **Phase 5** | Shared PII anonymizer, Markdown pipeline, document uploads, crypto-free `GateDO`, 6-tool MCP v2 & 2-kind `/approve` | Synced Worker↔browser anonymizer, born-digital `toMarkdown`, 6-tool MCP v2, ADR-0007 Markdown vault & `inbox_raw` verified | ✅ Implemented (2026-12-30) |

---

## Phase 0: Ingest spike ✅ (done 2026-12-22)

Confirmed on live Cloudflare Email Routing: Cloudflare's `Authentication-Results` and `ARC-Authentication-Results` are present and always first, spoofs reach the Worker labelled `dmarc=fail`, injected headers land after Cloudflare's, `+tag` routing works (including several tags), and Workers Free CPU is insufficient. See [spikes/email-auth/README.md](../spikes/email-auth/README.md).

---

## Phase 1: Walking skeleton ✅ (done 2026-12-23)

**Goal:** forward a newsletter, a calendar invite (`.ics`) and an eshop receipt with a PDF to `inbox+jobs@` / `inbox+shopping@` → an agent discovers tags (`tags_list`), filters (`inbox_list`), reads text + inline `.ics`, and downloads the PDF via a single-use `/d/:token` URL.

**Deliverables**
- `package.json`: runtime `postal-mime` only; devDependencies `wrangler`, `typescript`, `vitest`, `@cloudflare/vitest-plugin`.
- `wrangler.toml` with generic defaults (§12): DO binding, `new_sqlite_classes`, `BLOBS` R2 binding, `invocation_logs = false`.
- `src/index.ts`: `fetch` + `email` entry points and the router (including `GET /d/:token` and Worker-side inline attachment decryption).
- `src/config.ts` (§12, §13), `src/log.ts` (§11).
- `src/crypto.ts`: inbox `A256GCM` envelope + attachment blob sealing with AAD (§5.1), HMAC `Message-ID` hashing, base64url, `SHA-256` + `timingSafeEqual` compare (§5.3).
- `src/blobs.ts`: backend-agnostic `BlobStore` interface (`put`, `get`, `delete`) + `R2BlobStore` MVP implementation backed by `env.BLOBS` (§5.5).
- `src/ingest/verify.ts`: 64 KB header-first streaming split (chunk-boundary safe), unfolding (rejecting obsolete whitespace before `:`), RFC 5322 tokenizer (nested comments & quoted strings), Cloudflare-position sender check (`ARC` `i >= 1`, single `dmarc=` clause), `From` + `To` + `Message-ID` cross-checks (§4).
- `src/ingest/route.ts`: recipient → collection + tags (§3).
- `src/ingest/forward.ts`: best-effort `forwarded_from` extraction (`text` → stripped `html` fallback) + attachment filtering (drop `cid:` inline images `< 50 KB`, keep real attachments / `.pdf` / `.ics` / `.eml`) (§3).
- `src/email.ts`: the §4 pipeline (post-auth fail-fast `rawSize` check before buffering body, `raw` buffer release after parse, `Message-ID` HMAC dedup, sequential attachment sealing/upload, best-effort blob cleanup on failure). `vault@` is rejected with a generic message until Phase 2.
- `src/gate-do.ts`: 4-table schema (§6: `items`, `item_bodies`, `access_requests`, `config`), `putItem` (transactional + `UNIQUE(message_id_hmac)`), `tags_list`, `inbox_list` (`tags`, `from`, `q`, `since`/`until` on `created_at`, `has_attachments`, `after`, `before`), `inbox_read` (strictly `collection = 'inbox'`, `include_html`, auto-include on stub text, `has_html`, 2 MB cap, `truncated`), single-use `downloadTokens` mint/claim, lazy cleanup.
- `src/mcp.ts`: transport (`Content-Type: application/json`, stream-enforced 64 KB body cap), protocol version negotiation, Tool Annotations, self-correcting errors (with `traceId`), auth (§7), `tags_list`, `inbox_list`, `inbox_read`, Kill Switch check (defaults to enabled).
- Local dev & reproduction harness (dev-only, never bundled):
  - `scripts/dev-mocks.mjs`: zero-dependency local server on `127.0.0.1:9000` mocking Telegram `sendMessage` (printing clickable approve links and error alerts to stdout; Miniflare natively emulates R2).
  - `scripts/dev-send-email.mjs`: sends realistic Cloudflare-prefixed RFC 5322 email fixtures (newsletter, HTML-only forward, `.ics`, PDF receipt/invoice, spoof, DKIM replay) into `wrangler dev`'s local email handler endpoint.

**Verification**
- **Tests: `verify.ts`.** Use fixtures mirroring the spike's real header layout:
  - accept: real-shaped pass (`i=1`), real-shaped pass with upstream ARC (`i=2`);
  - reject: plain spoof (`dmarc=fail`); injected second `Authentication-Results` claiming `mx.cloudflare.net; dmarc=pass`; multiple `dmarc=` clauses in one header; `dmarc=pass` hidden in a nested comment `(a (dmarc=pass) b)` or quoted string `"foo; dmarc=pass"`; the `headers.get()` trap; missing ARC; Cloudflare's AR preceded by a non-trace field; `header.from` domain mismatch; two `From` fields; two addresses in `From`; obsolete `From :` or `To :` whitespace; `To` header missing `message.to` (DKIM replay blocked); two `To` fields; missing `Message-ID`; `postal-mime` `From`/`To`/`Message-ID` mismatch; sender not allowed; leading blank line; header block > 64 KB (verified without buffering full body, incl. chunk-boundary `\r\n\r\n`).
- **Tests: `route.ts` & `forward.ts`.** `inbox@` → no tags; `vault+tax+invoice@` → `[tax, invoice]`; uppercase lowercased; duplicates removed; reject invalid tag, > 5 tags, unknown collection. `forwarded_from` extracts Proton/standard forward headers from `text` and falls back to stripped `html` when `text` is absent/empty; drops `< 50 KB` `cid:` inline images while keeping PDFs, `.ics`, `.eml` and large inline images.
- **Tests: `blobs.ts` & ingest.** `R2BlobStore` `put`/`get`/`delete` round trip; blob failure during ingest triggers best-effort cleanup and rejects email; post-auth oversize raw (> 15 MB) fails fast before buffering body and logs `oversize_raw_email` + `rawSize` (whereas unauthenticated oversize spoofs fail silently with zero body buffered); oversize content (> 2 MB), oversize attachment (> 10 MB), duplicate `Message-ID`, and parse errors reject cleanly. Stored inbox row has plaintext metadata in `items`, sealed body in `item_bodies`, `message_id_hmac`, `attachment_count`, and R2 receives ciphertext only.
- **Tests: crypto, MCP & `/d/:token`.** Envelope & attachment AAD round trip; AAD tamper (swapping `id`, `collection` or `att:N`) fails; `timingSafeEqual` handles different token lengths without throwing. MCP: bad token `401`; `Origin` rejected; non-JSON `Content-Type` rejected; chunked > 64 KB body `413`; `GET` → `405`; notification → `202`; `tools/list` exposes the 5 annotated tools (`tags_list`, `inbox_list`, `inbox_read`, `vault_request`, `vault_result`); `tags_list` counts + totals; `inbox_list` filters (`from`, `q`, `since`/`until` on `created_at`, `has_attachments`, `after`, `before`); `inbox_read` scopes strictly to `inbox`, omits `html` only when `text` ≥ 200 chars (setting `has_html: true`) and auto-includes `html` on empty/stub text, enforces 2 MB cap (`truncated`), returns `.ics` inline (`≤ 128 KB` each, `≤ 512 KB` total; overflow spills to `/d/:token`) and binary/`> 128 KB` text as single-use `/d/:token` URLs. `/d/:token` succeeds once (`no-store`, `nosniff`, `CSP: default-src 'none'; sandbox`, sanitized filename), burns atomically (second `GET` → `404`), rejects `HEAD` (`405`, doesn't burn), expires after 3 min, and returns `403` when Kill Switch is off.
- **Tests: logging.** `log.ts` drops non-allowlisted fields (incl. download tokens, `forwarded_from`, filenames, storage secrets, header values); includes `traceId` (and matches error responses); logs sanitized `headerNames` only on header-position rejects; `ipTag` is deterministic, irreversible, and derived from `CF-Connecting-IP` only.
- **Local end-to-end smoke (`wrangler dev` + `scripts/dev-mocks.mjs`):** run `dev-mocks.mjs` + `wrangler dev`, inject newsletter, HTML-only forward, `.ics`, PDF receipt, spoof and DKIM-replay fixtures via `scripts/dev-send-email.mjs`, then exercise `tags_list`, `inbox_list`, `inbox_read` and single-use `/d/:token` downloads locally with zero cloud credentials.
- **Real deploy:** create EU Cloudflare R2 bucket and Email Routing rules (`inbox@`, `vault@`, catch-all Drop); forward a real HTML newsletter, a calendar invite (`.ics`), an eshop email with a PDF, and a ~8–10 MB PDF benchmark email to `inbox+test@`; test `tags_list`, `inbox_list`, `inbox_read` and `curl`ing the single-use PDF URL from both Claude Code and Antigravity (confirming real MCP tool timeouts on both harnesses and verifying Workers logs show allowlisted events only).

---

## Phase 2: Vault ✅ (done 2026-12-24)

**Goal:** forward an invoice with a PDF to `vault+tax+invoice@…` → an agent checks `tags_list`, calls `vault_request({ reason, tags: ["tax"] })` → a Telegram ping → you unlock on your phone, pick the item, approve → the agent receives the email text and downloads the decrypted PDF once via `/d/:token`.

**Deliverables**
- `src/crypto.ts`: vault envelopes (`items.summary_json` + `item_bodies.body_json` + `att:N` blob AAD), wrapped private key AAD, strict `/api/setup` JWK/KDF validation, session token sign/verify (§5).
- Ingest seals `vault` summaries (`items.summary_json`), bodies (`item_bodies.body_json`), and R2 attachments with a per-item `Item Key` wrapped to the stored public key (§4 step 6).
- `src/web/`: security headers (§9), Worker-served `/assets/*` (imported TypeScript string modules `src/assets/*.ts`), `Origin` + `Content-Type: application/json` validation on mutating `/api/*`, stream-enforced 64 KB body limit, `/setup` + `POST /api/setup`, `/api/auth/kdf`, `/api/auth/verify` (returning `{ sessionToken, wrapped_private_key_json }`, with `CF-Connecting-IP` IPv4 / expanded IPv6 `/64` rate limiter).
- `/approve/:requestId` page plus its APIs (`?all=&before=`, reading `items` without `item_bodies`; `GET /api/items/:id/body` enforcing `collection === 'vault'`); `src/assets/` (vanilla JS/CSS: KDF, unwrap, decrypt summaries/bodies, search/filter, **"Show all vault items"** toggle + off-tag badge, **"Load older"** pagination, untrusted `reason` framing + prominent `agentId` / disclosure warning, unchecked by default, Select All / Clear, graceful `401` mid-review re-unlock preserving selections, sticky Approve (N) / Deny bar, post-submit DOM clear).
- `GateDO`: `access_requests` (incl. `include_html`), caps (3 concurrent per agent, 6 global, 20/agent/hr), RAM releases holding decrypted text bodies (≤ 2 MB) + 32-byte `itemKeys` with **30 s hard redelivery grace window** + `waitUntil` keepalive (promptly cancelled via `cancelKeepalive`), single-use vault `/d/:token` minting/burning, waiters, abort-safe claiming via `stub.fetch(..., { signal })` (§6). Stateless Worker fetches/decrypts inline vault text attachments (`≤ 512 KB` total) via `BlobStore`.
- `src/telegram.ts`: minimal approval ping (§10); roll back request if Telegram fails.
- MCP `vault_request`, `vault_result` (§7, with updated `next_action` guidance and `include_html` support during grace).

**Verification**
- **Tests: crypto.** Vault summary/body/attachment AAD round trip; AAD tamper on `summary`, `body`, and `att:N`. Node suite: 600k PBKDF2 → HKDF split, `pkcs8` wrap/unwrap with AAD and `extractable: false`, pinned schemas.
- **Tests: setup and auth.**
  - `/setup` returns `503` without `SETUP_TOKEN` (or `< 16` chars), rejects wrong token (rate-limited), rejects private JWK fields (`d`, `p`, `q`, …), rejects `< 2048`-bit RSA keys or `< 600k` iterations, stores only `auth_key_hash`, returns `403` once set up.
  - Auth rejects bad `authKey`; `POST /api/auth/verify` returns `wrapped_private_key_json`; limiter keys on `CF-Connecting-IP` (ignores `X-Forwarded-For`), locks per IPv4 and per properly `::`-expanded IPv6 `/64`, evicts expired-then-LRU at 1,000 buckets without locking out others; session tokens survive DO eviction and fail after expiry/tampering; mutating `/api/*` rejects mismatched `Origin` and non-JSON `Content-Type`.
- **Tests: approval.**
  - Approve shell and unauthenticated APIs leak nothing; `GET /api/items/:id/body` rejects inbox IDs (`404`); `GET /api/approve/:id` reads `items` without touching `item_bodies`.
  - Tag filter is any-of; `?all=1` shows off-tag vault items; `before` cursor paginates past 200 items.
  - Approve accepts any valid `vault` item (including off-tag when the owner overrides); rejects empty selection, duplicates, > 50 items, inbox IDs, wrong Item Key (GCM failure), > 2 MB text bodies, expired/resolved requests.
  - Deny wakes waiters; another agent gets `not_found`.
- **Tests: releases & vault downloads.**
  - Aborted long-poll doesn't trigger `firstReadAt` or burn release; first claim starts 30 s grace window and mints single-use `/d/:token` URLs once; retry within 30 s by same `agent_id` returns the same payload (honoring `include_html`) without extending the window or un-burning used URLs; stub-text forwards auto-include `html`; inline attachments cap at 512 KB total and spill overflow to `/d/:token`; after 30 s RAM + SQLite row are wiped and `cancelKeepalive` resolves `waitUntil`.
  - Vault `/d/:token` fetches R2 ciphertext via `BlobStore`, decrypts using DO-held 32-byte `itemKey`, serves PDF once, and burns atomically; unclaimed release expires after 5 min; missing RAM release with `approved` row returns `expired`; caps (3/agent, 6 global, 20/hr) reject spam; Telegram failure rolls back request.
- **Tests: headers & assets.** CSP (incl. `default-src 'none'; sandbox` on `/d/*`), `nosniff`, `no-store` asserted on HTML, `/api/*`, `/assets/*`, and `/d/*`; zero inline `<script>`/`<style>`; `SETUP_TOKEN` sits outside `<form>`; visible read-only username field.
- **Real deploy:**
  - Run `/setup` from your laptop browser + password manager; verify unlock works on `/items` (on both laptop and phone) **before** deleting `SETUP_TOKEN`.
  - Run the full approval on your phone (Telegram's in-app browser disabled): forward a real PDF invoice → `vault_request` → approve → agent downloads & reads the PDF once via `curl` + native PDF reader.
  - **Keepalive check:** approve, wait ~4 minutes, then call `vault_result` and download the PDF; both must succeed.

---

## Phase 3: Items page and operations ✅ (done 2026-12-24)

**Deliverables:** the `/items` page (one flat, filterable list of both collections reading `items` only, Delete per row deleting blobs via `BlobStore` *before* atomically deleting `item_bodies` + `items`, Kill Switch toggle immediately wiping RAM releases/download tokens and waking waiters with `403`) with its APIs (§9); throttled post-auth/limit-hit/5xx-only `NOTIFY_ON_ERRORS` alerts (§10).

**Verification:** APIs reject unauthenticated calls, mismatched `Origin`, and non-JSON `Content-Type`; deleting an item with attachments deletes blobs first (if blob delete fails, SQLite rows stay intact for retry); toggling Kill Switch off immediately blocks `/mcp` and `/d/:token` with `403`, wakes waiting long-polls with `403`, and clears RAM releases; turning it back on restores access; error alerts fire (throttled to 1 per 15 min per error key) for post-auth ingest/limit failures (`oversize_raw_email`, `oversize_attachment`, etc.) and `5xx`, and **never** for unauthenticated spoof rejections or `401`/`403`/`404`.

---

## MVP Acceptance (production)

1. Deploy from Operator Machine using clean-shell (`zsh -f`) + ephemeral password-manager-injected `CLOUDFLARE_API_TOKEN` (no `wrangler login` on disk) and Operator-Machine-only `wrangler.prod.toml`. Run `/setup`, verify password-manager autofill unlock on `/items` (laptop + phone), delete `SETUP_TOKEN`, confirm `/setup` returns `403`.
2. Forward a newsletter, an `.ics` calendar invite, and an eshop PDF receipt to `inbox+shopping@` and a PDF invoice to `vault+tax+invoice@`. Send a spoof and a DKIM-replay test from another account and confirm both are rejected **without** triggering a Telegram alert. Forward an authenticated oversize test (> 15 MB) and confirm it rejects fast **with** a logged `oversize_raw_email` + Telegram alert.
3. An agent calls `tags_list`, filters `inbox_list` (`from`, `q`, `since`), reads the newsletter + inline `.ics` via `inbox_read`, and downloads the eshop PDF once via `/d/:token` (second `curl` → `404`).
4. The agent calls `vault_request({ reason, tags: ["tax"] })` → one Telegram ping with no reason or subject in it.
5. On the phone: unlock with password-manager autofill → tax items listed (with "Show all" toggle available), all unchecked → preview text → approve 1.
6. The agent receives the text and downloads the decrypted PDF once via `/d/:token`. After the 30 s grace window, `vault_result` returns expired/not found. Another agent's token can't query the request.
7. The Kill Switch immediately blocks agents, wakes active waits, and invalidates live download URLs; turning it back on restores access.
8. Workers logs contain allowlisted events only; Cloudflare R2 holds ciphertext only; Agent Host holds no vault keys, storage credentials, `wrangler.prod.toml`, or Cloudflare credentials.

---

## Phase 5: Anonymizer, Markdown Pipeline, Document Uploads & MCP v2 ✅ (implemented 2026-12-30)

Design record: [designs/anonymizer-markdown-mcp-v2.md](./designs/anonymizer-markdown-mcp-v2.md).

**Deliverables**
- **5A — Shared Anonymizer & Privacy UI:** pure zero-import `src/anonymizer.ts` (CZ/SK/PL diacritics incl. `ł`, multi-word stems, `+subaddress` emails, bounded phones, CZ/SK/PL bank twins, IIN+Luhn cards, slashed RČ, strict PESEL, JWT/API keys, smart URL scrubbing, priority-first overlap resolution) synced to `src/assets/anonymizer-js.ts` via `scripts/sync-anonymizer-asset.mjs`; `GET`/`PUT /api/anonymizer-profile` sealed under `INBOX_KEY`; `/items` unconfigured banner, Privacy modal (`P`), and live `<mark>` test scratchpad.
- **5B — Markdown Pipeline & Document Upload:** `src/ingest/markdown.ts` (`htmlToMarkdown`, leaf GFM tables, tracking-param stripping, `hasRichHtmlStructure` excluding `<a href>`, `createWorkersAiToMarkdown` with `images: { convert: false }`, `no_text_layer` scanned PDF detection, `image_raw_only` skip, shared `12 s` deadline across unwrapped `.eml` batches, dedup-first, JSON-serialized byte-budget truncation within `4 MB`); `POST /api/import/document` (clean URL, `X-Gate-Meta` header, `10 MB` cap, `201`/`200`/`409`); idempotent SQLite migrations (`items.effective_date_ms`, `access_requests.{kind, include_raw, request_params_json}`); unified `/items` Import modal & Inspector Markdown preview.
- **5C — Crypto-Free `GateDO`, 6-Tool MCP v2 & 2-Kind `/approve`:** `src/release.ts` moves all `INBOX_KEY`/`itemKey` decryption and `anonymize()` out of `GateDO`; 6 flat tools (`tags_list` with inbox date span, `inbox_search` with anti-oracle anonymized `query` + 25-row batched `body_query`/`match_snippet` + opaque cursor, `inbox_read` with unified `attachments[]` + `max_chars`/`offset`/`attachment_index` paging + hints, `inbox_raw_request`, `vault_request` with `since`/`until`/`raw` + `[RAW]` ping, `access_result`); 2-kind `/approve/:id` (`vault` ADR-0007 `itemKey` verification + immediate zeroing on Markdown mode, `raw` downgrade toggle, live `<mark>` preview, `extraTerms`, per-item opt-out; `inbox_raw` skipping RSA unwrap with per-part checkboxes & deleted-item notices).
- **5D — Docs:** updated [ARCHITECTURE.md](./ARCHITECTURE.md), [DEPLOY.md](./DEPLOY.md), [MVP_PLAN.md](./MVP_PLAN.md), [README.md](../README.md), [CONTEXT.md](../CONTEXT.md), and [AGENTS.md](../AGENTS.md).

**Verification**
- Automated: `node scripts/sync-anonymizer-asset.mjs --check`, `npm run typecheck`, `npm run test:node` (3/3: PBKDF2 600k + anonymizer parity), `npm test` (19/19 files, 248/248 tests).
- **Real-deploy check:** add `[ai] binding = "AI"` to Operator-Machine `private/wrangler.prod.toml`, deploy, wipe test items & re-upload, save your PII profile on `/items` → **Privacy**, and verify forwarded CZ/SK/PL receipts, born-digital & scanned PDFs (`no_text_layer`), `inbox_raw_request`, and `vault_request` (both Markdown and `raw: true`) with real MCP agents.

---

## Backlog (post-MVP)

Intentionally deferred to keep MVP small, auditable, and shippable — grouped by domain and ordered roughly by value within each group:

### Core Security & Storage Extensions
1. **Browser-encrypted document uploads** — encrypt PDFs/scans in the browser and stream ciphertext through the Worker straight to R2 (`env.BLOBS.put`, keeping CSP `connect-src 'self'`). Achieves true end-to-end zero-knowledge even at ingest for medical, finance, and tax files. *(Worker-mediated uploads shipped in Phase 5B; browser-side pre-encryption remains post-MVP.)*
2. **Configurable S3 / Backblaze B2 `BlobStore` adapter** — hand-rolled Web Crypto SigV4 adapter behind `src/blobs.ts` if storage ever outgrows R2's 10 GB free tier or multi-cloud separation is desired. *(Deferred: R2 covers < 5 GB at \$0 with zero signing code or secrets.)*
3. **Restrict sensitive tags** (e.g. `medical`) to named agents or a local/private LLM.
4. **Passphrase rotation** (re-wrap private key, replace `auth_key_hash`) and **passkeys + PRF** unlock (or native mobile wrapper).
5. **Cryptographic DKIM or ARC-seal verification** in the Worker ([ADR-0003](./adr/0003-sender-verification-by-header-position.md)).

### Workflow & UX
6. **Browser-side PDF preview/download** on `/approve/:id` (Worker proxies raw ciphertext from `BlobStore`; browser decrypts locally with `itemKey` into a `blob:` URL). *(Deferred: filename, MIME type, size, and Markdown text preview suffice for MVP.)*
7. **Human-executed outbound actions** — agent proposes a reply, calendar event, or reminder; owner gets one-tap `mailto:` / `.ics` links (later possibly Cloudflare Email Sending, always per-message approved and never pre-approvable, [ADR-0010](./adr/0010-approval-is-disclosure.md)).
8. **Base64 `attachment_read` MCP tool** (`EmbeddedResource` blob, capped for small files) for non-shell MCP clients such as Claude Desktop.
9. **Inbox retention** (auto-delete inbox items and blobs after N days). *(Tag editing & bulk triage shipped in Phase 4.)*
10. **Live approve session** (an unlocked tab receives follow-up requests without new links) and **optional feedback note** on approve/deny (RAM-only, returned to the agent).
11. **Mail polish:** deeper recursive `.eml` unwrapping (1-level unwrapping & HTML→Markdown shipped in Phases 4–5).

### Platform, Protocol & Operations
12. **Catch-all typo/attack reporting:** route unknown recipients through a lightweight logger or throttled summary so mistyped addresses (`valut@`) don't vanish silently.
13. **Alternative notifiers** (Web Push with end-to-end encrypted payloads, ntfy) ([ADR-0008](./adr/0008-minimal-telegram-notifications.md)).
14. **MCP Tasks / URL elicitation** or SSE `notifications/progress` keepalives once client support matures ([ADR-0009](./adr/0009-long-poll-over-mcp-tasks.md)).
15. **Email Routing rules managed with Wrangler**, so routing becomes declarative config instead of dashboard clicks.
16. **Cloud staging Worker** (config-only Operator-Machine `wrangler.staging.toml` with separate DO, `staging-inbox@`/`staging-vault@` Email Routing rules, and separate R2 bucket) once production holds long-lived sensitive documents.
17. **Remote Adapters** (WhatsApp, local mail bridge) on a homelab; revisit the platform choice then ([ADR-0001](./adr/0001-cloudflare-workers-single-durable-object.md)).
