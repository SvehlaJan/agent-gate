# agent-gate — Architecture

This is the single source of truth for behaviour. Terms are defined in [CONTEXT.md](../CONTEXT.md), the reasons and rejected alternatives behind decisions in [docs/adr/](./adr/README.md), empirical ingest evidence in [spikes/email-auth/README.md](../spikes/email-auth/README.md), and the build order and post-MVP roadmap in [MVP_PLAN.md](./MVP_PLAN.md).

**Contents:** [1. Overview](#1-overview) · [2. Threat Model](#2-threat-model) · [3. Collections, Tags & Items](#3-collections-tags--items) · [4. Ingestion](#4-ingestion-email-handler-stateless-worker) · [5. Cryptography](#5-cryptography) · [6. Storage](#6-storage-gatedo--cloudflare-r2) · [7. MCP Contract](#7-mcp-contract-post-mcp--get-dtoken) · [8. Approval Flow](#8-approval-flow) · [9. Web UI & HTTP API](#9-web-ui--http-api) · [10. Notifications](#10-notifications-notifytelegram) · [11. Logging](#11-logging--observability) · [12. Configuration](#12-configuration) · [13. Limits & Scaling Boundaries](#13-limits--scaling-boundaries)

---

## 1. Overview

```text
 Owner mailbox (provider with DMARC-aligned DKIM)
   │  forward to  inbox[+tag…]@example.com  or  vault[+tag…]@example.com
   ▼
 Cloudflare Email Routing ──► email() handler (stateless Worker)
                              stream 64 KB headers → verify → route → parse → seal
                                │                                    │
                                │ (sealed blobs, BlobStore)          │
                                ▼                                    ▼
                        Cloudflare R2 (EU)  ┌─────────────────────────────────────────────┐
                        ciphertext only     │ Worker  gate.example.com                    │
                                ▲           │   POST /mcp · GET /d/:token (single-use)    │
                                └───────────┤   /setup · /approve/:id · /items · /api/*   │
                                            │  ┌───────────────────────────────────────┐  │
                                            │  │ GateDO — single SQLite Durable Object │  │
                                            │  │   SQLite: items · item_bodies ·       │  │
                                            │  │           access_requests · config    │  │
                                            │  │   RAM:    releases · downloadTokens · │  │
                                            │  │           waiters · rate limits       │  │
                                            │  └───────────────────────────────────────┘  │
                                            └──────┬────────────────────────────▲─────────┘
                                                   │ Telegram ping              │ MCP + HTTPS /d/:token
                                                   ▼                            │
                                            Approver device              Agent hosts (VPS, laptop)
                                            browser + password manager   MCP clients (Claude Code, …)
```

- **Inbox**: low-sensitivity mail and uploaded documents (newsletters, job alerts, eshop orders, bookings, calendar invites, PDFs/docs). Agents search and read clean, PII-anonymized Markdown freely via `inbox_search` / `inbox_read`; un-anonymized text, raw HTML, and original files require human approval via `inbox_raw_request`.
- **Vault**: sensitive mail and uploaded documents (invoices, private correspondence, medical/finance/tax files). Encrypted to a key only the Approver's browser can unlock. An agent receives vault content only after the Approver picks items on `/approve/:id` (defaulting to anonymized Markdown; optional `raw: true`).
- **Tags**: subaddress parts (`vault+tax+invoice@…`) or upload metadata (`X-Gate-Meta`), used to scope search and approval. Agents see active tag names and counts via `tags_list` (plus `inbox.oldest_date`/`newest_date`, never `vault` dates or metadata).
- **Attachments & Markdown pipeline**: all kept attachments (PDFs, Office, `.ics`, `.eml`, images) are AES-256-GCM sealed at ingest and stored in Cloudflare R2 (EU jurisdiction) behind a thin `BlobStore` interface (`src/blobs.ts`, so an S3/Backblaze B2 backend can be added via config later). At ingest, UTF-8 text attachments are stored directly as `inline_text` Markdown, born-digital documents (`.pdf`, Office, `.xml`, `.html`) are converted via Workers AI `env.AI.toMarkdown()` (`images: { convert: false }`), and images are skipped (`image_raw_only` — zero vision AI cost, zero non-EU image upload). Strictly single-use, 3-minute capability URLs (`GET /d/:token`) are minted **only** on human-approved raw releases (`inbox_raw_request` or `vault_request({ raw: true })`).

Platform: Cloudflare Workers **Paid** plan, one **crypto-free** SQLite Durable Object (`GateDO` — never reads `INBOX_KEY` or decrypts envelopes), Cloudflare R2 (ciphertext-only attachment blobs behind `BlobStore`), Workers AI binding (`AI`, born-digital `toMarkdown()` only), and `postal-mime` as the only runtime dependency ([ADR-0001](./adr/0001-cloudflare-workers-single-durable-object.md), [ADR-0002](./adr/0002-workers-paid-parse-at-ingest.md), [ADR-0013](./adr/0013-r2-sealed-attachments-and-capability-urls.md)).

- **Design goals:** personal single-owner scale (< 5 GB, ~ \$5/mo), zero-ops edge runtime, fail-closed ingest, zero-knowledge vault at rest, clean extension seams where justified (`BlobStore`), and minimal dependencies.
- **Explicit non-goals:** multi-tenant SaaS, server-side vault full-text search, active protection against a compromised Cloudflare account, or post-disclosure DLP on the agent host.

---

## 2. Threat Model

**Assets:** vault plaintext (bodies + attachments) › inbox plaintext › item metadata and tags › agent tokens › vault passphrase › Worker code and Cloudflare deploy tokens (plus external storage secrets if an optional S3/B2 adapter is enabled later).

| Adversary | Mitigation | Residual risk (accepted) |
|---|---|---|
| **Prompt-injected agent** (most likely) | Vault reads need human approval; caps on requests; all content is labelled untrusted; Kill Switch; Operator Machine uses project-scoped MCP, OS agent sandboxing (`sandbox-exec`), manual approval of shell/write calls, clean-shell deploys (`zsh -f`), and ephemeral 1Password-gated Cloudflare tokens (no `wrangler login` on disk) | Reads inbox freely; may exfiltrate anything it legitimately received over its own internet access; on a single-user Operator Machine that also runs agents, same-UID defense-in-depth relies on OS sandboxing and manual shell approval rather than a hard OS-user boundary ([ADR-0012](./adr/0012-deploy-boundary-and-supply-chain.md)) |
| **Agent host compromise** (OS user) | Host holds only its own agent tokens; no vault keys, no storage credentials, no deploy credentials, no `wrangler.prod.toml` | Can read inbox, spam requests, **write the gate's source code** → diff, `package-lock.json`, and `node_modules` review before every deploy ([ADR-0012](./adr/0012-deploy-boundary-and-supply-chain.md)) |
| **Spoofed or replayed sender** | Cloudflare authentication headers verified by position before buffering the body, plus exact `To` match against `message.to` (blocks third-party DKIM replay) and HMAC `Message-ID` deduplication ([ADR-0003](./adr/0003-sender-verification-by-header-position.md)); no Telegram spam alerts on unauthenticated rejects | Write-only: can plant junk or injection text only if DMARC and `To` somehow passed; cannot read anything |
| **Cloudflare storage / PITR / R2 leak** | All item bodies, R2 attachment blobs, and `config.anonymizer_profile_json` are AES-256-GCM sealed; vault private key only wrapped (vault blobs need browser-unwrapped Item Keys); `vault` `effective_date_ms` is always `NULL`; `GateDO` holds zero `INBOX_KEY` state; R2 has no DO 30-day PITR or hidden versions | Inbox metadata (incl. `forwarded_from` and `effective_date_ms`), tags and request reasons are plaintext in DO SQLite (kept 30 days in DO PITR); R2 blob sizes, counts and collection prefixes are visible; inbox blobs and `anonymizer_profile_json` readable only if `INBOX_KEY` also leaks |
| **Workers AI `toMarkdown()`** | Receives only born-digital documents (`.pdf`, Office, `.xml`, `.html`) with `images: { convert: false }`; images are never sent to Workers AI vision models (`image_raw_only`) | Born-digital document bytes are processed transiently by Cloudflare Workers AI during ingest/upload |
| **Leaked capability download URL (`/d/:token`)** | 256-bit random token, strictly single-use (burns atomically on first `GET`), 3-minute TTL, `no-store`, `CSP: default-src 'none'; sandbox`, revoked immediately by Kill Switch; minted only on approved raw releases | If intercepted *before* the agent fetches it within 3 min, exposes that one already-disclosed attachment |
| **Cloudflare insider / legal request** | Vault items and attachments at rest unreadable without the passphrase | Sees mail and attachments in plaintext as they arrive, approved releases (and vault attachments transiently during download), and inbox |
| **Cloudflare account takeover** | Deploy Boundary, account 2FA, ephemeral 1Password-gated API token | Could serve modified JS and capture the vault key on the next unlock (inherent to web-served crypto) |
| **Telegram** | Pings carry only agent ID, optional `[RAW]` flag + tags (for `vault`) or item count (for `inbox_raw`), and a link; error alerts throttled and post-auth/5xx only | Learns when agents ask, whether raw was requested, and which tags (or item count) |
| **Agent's LLM provider** | — | Receives every approved item ([ADR-0010](./adr/0010-approval-is-disclosure.md)) |
| **Lost or stolen approver device** | Password manager plus device lock; 10-minute session in RAM only; DOM cleared after submit | — |

**Non-goals:** protecting against a malicious Worker deploy or a compromised Cloudflare account; hiding approved content from the agent's LLM provider or its local transcripts; preventing exfiltration of data an agent has already received.

> **Approval is a disclosure decision.** Once approved, content belongs to the agent, its LLM provider and its harness transcript. The approve page shows exactly what will be released and frames the agent's `reason` as untrusted text.

---

## 3. Collections, Tags & Items

| Collection | Address | Body & attachments sealed with | Listing visible to agents | Agent read |
|---|---|---|---|---|
| `inbox` | `inbox[+tag…]@example.com` or upload | **Inbox Key** (Worker secret, AES-256-GCM) | Anonymized Item Metadata + inbox date span | Anonymized Markdown free (`inbox_search`, `inbox_read`); raw text/HTML/files via `inbox_raw_request` |
| `vault` | `vault[+tag…]@example.com` or upload | **Vault Key** (RSA-OAEP public key wrapping per-item AES-256-GCM Item Key) | active tag names & counts only (`tags_list`, never dates) | only via an approved Access Request (default anonymized Markdown; optional `raw: true`) |

- **Tags:** taken from the recipient local part (split on `+`) or upload `X-Gate-Meta`. Each tag is lowercase and matches `^[a-z0-9-]{1,32}$`; at most 5 per item, duplicates removed. An invalid tag rejects the message. Tags are stored in plaintext (treat tag names as broad non-sensitive buckets such as `tax`, `finance`, `medical`, `jobs`). In `inbox_search`, `tags` is **AND-match** (plus optional `exclude_tags`); `/approve/:id` vault listing defaults to any-of tag hint with a `"Show all vault items"` override.
- **Verified live ([ingest spike](../spikes/email-auth/README.md)):** `spike+tax+invoice@` reaches the rule for `spike@`, and the full recipient (including `+…`) is passed to the Worker.
- **Forwarded sender & date extraction (`forwarded_from`, `forwarded_date`):** because accepted mail is forwarded by the owner, RFC 5322 `From:` is always an `ALLOWED_SENDERS` address. At ingest, a best-effort linear parser scans the top `2048` chars of `text` (else the tag-stripped top `2048` chars of the first `16 KB` of `html`) with a `1024`-char window after English/Czech forward markers (`Forwarded message`, `Original message`, `Přeposlaná zpráva`, `Původní zpráva`) for `From:`/`Od:` (`forwarded_from`) and `Date:`/`Sent:`/`Datum:`/`Odesláno:` (`forwarded_date`, ISO-8601 UTC; ambiguous slash dates rejected, out-of-range dates fall back to `null` without rejecting ingest).
- **Attachment selection:** keep all real attachments (`disposition === "attachment"`, plus any `application/pdf`, `text/calendar`, `message/rfc822`, or parts without a `contentId`). Drop small `disposition === "inline"` images with a `contentId` (`size < 50 KB`) so email signature logos and tracking pixels do not clutter blob storage or MCP responses. Attached `.eml` (`message/rfc822`) parts are stored as normal downloadable attachments **except** when an inbound email has an empty body (trimmed `text` and stripped `html` empty) and all kept outer attachments are `message/rfc822`, in which case `handleEmail` unwraps them 1 level deep into individual items (§4).
- **Item Content** (the sealed body, identical shape for both collections):
  ```json
  {
    "kind": "email",
    "headers": { "from": "…", "to": "…", "subject": "…", "date": "ISO-8601", "message_id": "<…>" },
    "forwarded_from": "Acme Corp <billing@acme.example> or null",
    "forwarded_date": "2024-11-18T09:41:00.000Z or null",
    "text": "text/plain body or null",
    "html": "text/html body or null",
    "markdown": "converted Markdown body or null",
    "markdown_status": "ok",
    "markdown_truncated": false,
    "attachments": [
      {
        "index": 0,
        "filename": "invoice.pdf",
        "content_type": "application/pdf",
        "size": 85429,
        "blob_key": "vault/<itemId>/0",
        "iv": "<b64url 12B>",
        "has_markdown": true,
        "markdown_status": "ok",
        "markdown": "converted attachment Markdown or null",
        "markdown_truncated": false
      }
    ]
  }
  ```
  For standalone documents (`kind: "document"`), primary converted Markdown lives on `ItemContent.markdown` / `ItemContent.markdown_status`, while `attachments[0]` stores the sealed original file (`blob_key`, `iv`, `markdown: null`).
- **Item Metadata** (inbox only, plaintext): `{ kind?, from, forwarded_from, forwarded_date?, subject, date, markdown_status?, attachments: [{ index, filename, content_type, size, has_markdown?, markdown_status? }] }`.
- **Item Summary** (vault only, sealed separately in `items.summary_json` so the approve page can list items without touching `item_bodies`): the same shape as Item Metadata.
- **Unified `attachments[]` Markdown-first delivery:** `inbox_read` and default `vault_request` return clean anonymized Markdown on the item and inline inside `attachments[]` (UTF-8 text stored as `inline_text`, born-digital documents converted via `env.AI.toMarkdown()` at ingest, images flagged `image_raw_only`, scanned PDFs flagged `no_text_layer`) with zero raw `html` and zero `/d/:token` URLs. Strictly single-use `download_url` entries (`GET /d/:token`, 3-min TTL) are added onto matching `attachments[]` entries **only** on human-approved raw releases (`inbox_raw_request` or `vault_request({ raw: true })`).

---

## 4. Ingestion (`email()` handler, stateless Worker)

All failures call `message.setReject(<generic reason>)` synchronously and log `email.ingest` with an `errorCode` and relevant sizes. Nothing is ever silently truncated (fail fast). Error alerts to Telegram fire **only** for post-auth failures (including oversize/limit rejections so you know immediately when to raise a ceiling) and unexpected `5xx` (§10).

1. **Header-first streaming & split (pre-auth):** Cloudflare Email Routing already caps inbound messages at 25 MiB. Read `message.raw.getReader()` incrementally up to the first blank line (`\r\n\r\n` or `\n\n`, handling chunk boundaries and mixed line endings); reject if the message starts with a blank line, reaches EOF with no blank line, or if the header block exceeds 64 KB. Keep the buffered header chunks without reading the remaining body until auth and size checks pass. Unfold the header fields in order, rejecting obsolete whitespace before `:` (e.g. `From :`, `To :`).
2. **Sender & anti-replay verification (fail closed, before buffering body):**
   - `TRACE = {received, arc-seal, arc-message-signature, arc-authentication-results, received-spf}`.
   - Let `AR` be the **first** `Authentication-Results` field and `ARC` the **first** `ARC-Authentication-Results` field. Both must exist, and **every field before each of them must be in `TRACE`**.
   - Parse each value with a proper RFC 5322 character-scanner tokenizer handling nested `(...)` comments, escaped parens, and quoted strings `"..."` (no naive regex comment stripping), then split clauses on unquoted `;`:
     - `AR`: the authserv-id must be `mx.cloudflare.net`.
     - `ARC`: must start with `i=<N>` (`N` integer `≥ 1`), then authserv-id `mx.cloudflare.net`.
   - **Direct owner forwards** (default, when `message.from` does not end with `@forward.protonmail.ch`):
     - Both `AR` and `ARC` must contain **exactly one** `dmarc=` method clause, whose result is `pass` and whose `header.from` matches the exact `From` domain (case-insensitive).
     - Exactly **one** `From` field whose address list (`postal-mime` `addressParser`) has exactly **one** address, which must be in `ALLOWED_SENDERS` (case-insensitive).
     - Exactly **one** `To` field whose address list (`postal-mime` `addressParser`) contains the exact `message.to` address (case-insensitive). Because providers like Proton sign `To` in DKIM, this blocks third-party DKIM replay of emails you sent to other recipients ([ADR-0003](./adr/0003-sender-verification-by-header-position.md)).
     - Exactly **one** non-empty `Message-ID` field (used for HMAC deduplication in step 5).
   - **Proton Mail auto-forwards (`inbox` only)** (when `message.from` ends with `@forward.protonmail.ch`, case-insensitive):
     - `routeRecipient(message.to)` must resolve to `collection === "inbox"`; any `vault` or non-`inbox` target rejects pre-auth with `auto_forward_inbox_only`.
     - `message.from` (trimmed, lowercased) must strictly equal `<ownerLocal>=<ownerDomain>+<toLocal>=<toDomain>@forward.protonmail.ch` for an address in `ALLOWED_SENDERS` (`auto_forward_envelope_mismatch` otherwise).
     - Both `AR` and `ARC` (same position-verified `mx.cloudflare.net` block above) must contain **exactly one** `spf=` clause carrying an `smtp.mailfrom` property (ignoring Cloudflare's separate `smtp.helo=` clause; unquoting `smtp.mailfrom="..."`), whose result is `pass` and whose unquoted `smtp.mailfrom` equals `message.from` (case-insensitive). `dmarc=pass` and `arc=pass` are intentionally not required on relayed mail.
     - The **first** `X-Pm-Forwarded-From` header must exist and parse (unflattened `addressParser`) to a single non-group address matching the matched `ALLOWED_SENDERS` owner (`forwarded_from_mismatch` otherwise; checking only the first prevents DoS via a lower injected header).
     - Exactly **one** `From` field with a single valid non-group address (not checked against `ALLOWED_SENDERS`) and exactly **one** non-empty `Message-ID` field; `To` is not checked against `message.to`.
   - **Never** use `message.headers.get()`: it joins duplicate fields, and [the live ingest spike](../spikes/email-auth/README.md) proved that this accepts spoofs.
3. **Route & fail-fast raw size check (post-auth, still before buffering body):**
   - Derive the collection and tags from `message.to` (§3). Reject (and log + alert) an unknown collection, invalid tags, or `vault` before `/setup` has completed (no Vault Key yet).
   - Reject if `message.rawSize > MAX_RAW_EMAIL_BYTES` (15 MB) with `errorCode: "oversize_raw_email"`. Because sender verification already succeeded, this fails fast with ≤ 64 KB buffered while logging `rawSize` and firing a throttled Telegram error alert so you immediately see when a limit needs raising.
4. **Buffer remainder & parse:** read the remaining chunks of `message.raw`, enforcing actual `bytes.byteLength <= MAX_RAW_EMAIL_BYTES`. Run `PostalMime.parse(raw, { maxNestingDepth: 20, maxPartCount: 50, maxHeadersSize: 524288 })`, then **immediately release the `raw` buffer reference** to keep peak RAM well below the 128 MB isolate limit.
   - Cross-check that `postal-mime`'s parsed `email.from.address` matches the verified `From` address, `email.to` contains `message.to` (case-insensitive; **direct owner forwards only**), and `email.messageId` matches the header `Message-ID` from step 2 (closes parser differentials). On Proton auto-forwards, `from` is stored formatted with display name (`formatImportFrom(email.from)`), `forwarded_date` falls back to `clampEmailDate(email.date)`, and `message/rfc822` unwrapping is disabled (kept as a regular attachment).
   - **Empty-body `message/rfc822` unwrapping (Thunderbird "Forward as Attachment", direct owner forwards only):** checked after cross-checks and before outer `sealAndStoreEmail` (so wrapped messages are bounded by `MAX_RAW_EMAIL_BYTES`, not the 10 MB single-attachment cap). `postal-mime` runs with `forceRfc822Attachments: true` so `inline` or missing-disposition `message/rfc822` parts are never merged into the parent body. When trimmed `email.text` is empty (or Proton Mail Bridge's literal `"Empty Message"` placeholder), stripped `email.html` is empty or that same placeholder (handling empty HTML boilerplate like `<body><p><br></p></body>`), there is ≥ 1 kept outer attachment (after dropping `< 50 KB` `cid:` inline images), and **all** kept outer attachments are `message/rfc822` (`attachment` or `inline` disposition), `handleEmail` unwraps them **1 level deep**, sequentially, governed by the existing outer 15 MB / 50-part ceilings. Each inner `.eml` reuses the `importRawEml` pipeline (header validation, inner `From`, `To`, `Subject`, `forwarded_from`, `forwarded_date ?? clampEmailDate(inner.date)`, inner `Message-ID` dedup with SHA-256 fallback, outer `+tags`, and sequential R2 attachment sealing; any nested `message/rfc822` inside stays a regular attachment). Duplicate inner `.eml`s are skipped when ≥ 1 new item is stored; an all-duplicate batch rejects with `duplicate_message_id`. Per-item validation errors continue through the batch, 5xx storage errors abort early, and any failure rejects the outer SMTP message + triggers a throttled Telegram alert (already-stored items stay persisted and dedup cleanly on retry). Emits **one aggregate `email.ingest` log line** per SMTP delivery (`itemCount`, `skippedCount`, `failedCount`, `attachmentCount`, `itemId` when `itemCount === 1`, summed sizes/timings, and `errorCode` of the first failure on reject).
   - Extract best-effort `forwarded_from` (§3) and filter kept attachments (§3).
   - Reject (log + post-auth Telegram alert with sizes) on a parse error, if raw Item Content (before Markdown, excluding raw attachment bytes) exceeds `MAX_RAW_CONTENT_BYTES` (2 MB), subject > 500 chars, > 50 kept attachments, filename > 255 chars, or any kept attachment > `MAX_ATTACHMENT_BYTES` (10 MB).
5. **Deduplicate `Message-ID` (before AI or R2 writes):** compute `messageIdHmac = HMAC-SHA256(SESSION_SECRET, "mid:" + collection + ":" + normalizedMessageId)` (hex). Pre-check `GateDO` (and enforce `UNIQUE(message_id_hmac)` on insert in step 7) so retries and replays reject fast with `errorCode: "duplicate_message_id"` before calling `env.AI.toMarkdown()` or writing blobs.
6. **Markdown conversion, seal & upload attachments sequentially via `BlobStore`** (`src/ingest/markdown.ts`, §5.1, §5.5) with a fresh UUIDv7 `itemId`:
   - **Email body Markdown (`selectEmailBodyMarkdown`):** deterministic linear `htmlToMarkdown` strips `<script>`/`<style>`/`<head>`/comments, hidden elements, tracking pixels, empty-label anchors, dangerous schemes (`javascript:`, `vbscript:`, `data:`), and common email click-tracking/auto-login params (`utm_*`, `fbclid`, `gclid`, `mc_*`, `mkt_tok`, `_hs*`, LinkedIn `lipi`/`trk*`/`midToken`/`otpToken`, etc.); decodes extended named & numeric HTML entities (incl. `&middot;`) and strips zero-width chars (`&zwnj;`, `&zwj;`, `&shy;`, `\u200B`–`\u200F`, `\u034F`, `\uFEFF`); flattens nested layout tables while rendering leaf GFM pipe tables; trims collapsed inter-tag HTML leading spaces and keeps `<blockquote>` prefixes consistent across links and tables. Uses HTML→Markdown when `text` is absent, `< 200` trimmed chars, or `hasRichHtmlStructure` matches (`<table>`, `<h1>`–`<h6>`, `<ul>`, `<ol>` — explicitly excluding `<a href>`). After body selection, `stripForwardWrapper` strips the outermost inline forward header block (EN/CZ markers & headers, including Thunderbird's 2-column header table) and unwraps uniform forward quoting/indentation while preserving any owner note above the forward and keeping raw `text`/`html` untouched.
   - **Sequential attachment conversion (shared `12 s` deadline across the whole SMTP delivery including unwrapped `.eml` batches; `5 s` per-attachment timeout):**
     - Direct UTF-8 text (`.ics`, `.txt`, `.csv`, `.json`, `.md`) → `markdown_status: "inline_text"` (zero AI call).
     - Born-digital documents via `env.AI.toMarkdown()` (`.pdf` ≤ `10 MB`; `.docx`, `.odt`, `.xlsx`, `.xlsm`, `.xlsb`, `.xls`, `.ods`, `.numbers`, `.xml`, `.html`/`.htm` ≤ `4 MB`) with `images: { convert: false }`. Scanned PDFs (`> 50 KB` yielding `< 50` trimmed chars) are flagged `no_text_layer`.
     - Images (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.bmp`, `.svg`) are skipped completely (`image_raw_only`, zero Workers AI vision cost).
     - Fail-open on AI errors/caps: `too_large`, `skipped_budget`, `failed` (logged as `ai.to_markdown`), or `unsupported`.
   - **JSON-safe truncation:** truncate attachment Markdowns to `MAX_ATTACHMENT_MARKDOWN_BYTES` (`512 KB`) and track actual remaining `JSON.stringify(content)` bytes inside `MAX_CONTENT_BYTES` (`4 MB`) so escaping can never trigger `oversize_content` (marking `markdown_status: "truncated"` / `markdown_truncated: true`).
   - Seal and `put` attachments **one at a time** (never `Promise.all`, keeping peak memory bounded on 128 MB Workers) for both `inbox` (`INBOX_KEY`) and `vault` (per-item `Item Key` wrapped to Vault public key). On failure, best-effort `blobStore.delete` uploaded blobs, reject, and alert (`blob_put_failed`).
7. **Store:** `GateDO.putItem(...)` (writes `items` + `item_bodies` atomically in a SQLite transaction, including `message_id_hmac`, `attachment_count`, and `effective_date_ms` for `inbox` only — `vault` stays `NULL`). If `putItem` fails, best-effort `blobStore.delete` all uploaded blobs for this `itemId`, reject, and alert. Log `email.ingest` (incl. `aiMs`, `markdownBytes`, `blobMs`).

### 4.1 Standalone Document Import (`POST /api/import/document`)

Authenticated uploads (`Authorization: Bearer <sessionToken>`, `Origin` check, `Content-Type: application/octet-stream`, `10 MB` streamed body cap, **zero query parameters**) carry metadata in **`X-Gate-Meta`** (base64url UTF-8 JSON, ≤ `4 KB`): `{ collection, tags?, filename, contentType?, title?, date? }`.
- Missing `contentType` is inferred from sanitized filename extension; unknown executables are rejected.
- `vault` uploads return `409` if `/setup` is not completed.
- Deduplicates via `HMAC-SHA256(SESSION_SECRET, "doc:" + collection + ":" + sha256Hex(rawBytes))` **before** `env.AI.toMarkdown()` or R2 writes (`200 { ok: true, status: "duplicate", collection }` on duplicate).
- Converts text/born-digital docs with the same §4 step 6 pipeline (skipping images as `image_raw_only`), seals original bytes to `<collection>/<itemId>/0`, stores `ItemContent` with `kind: "document"` and primary `markdown`, logs `items.import_document` (never logging `X-Gate-Meta`, filename, or title), and returns `201 { ok: true, status: "imported", id, collection, tags, markdown_status }`.

---

## 5. Cryptography

All cryptography uses Web Crypto (`crypto.subtle`) in both the Worker and the browser.

### 5.1 Sealed Envelopes (`v: 1`) & Attachment Blobs

AAD (UTF-8): `v=1|alg=<alg>|id=<itemId>|collection=<collection>|part=<body|summary|att:N>`. This binds each part and each attachment blob to its item and index, preventing cross-item or cross-index swaps.

Summary and body envelopes are stored in **separate columns/tables** (`items.summary_json` vs. `item_bodies.body_json`) so list queries never load or parse multi-MB bodies:

```jsonc
// items.summary_json (vault only; NULL for inbox)
{ "v": 1, "alg": "RSA-OAEP-256+A256GCM",
  "wrappedKey": "<b64url RSA-OAEP(SHA-256) of 32-byte Item Key>",
  "summary": { "iv": "<b64url 12B>", "ct": "<b64url>" } }

// item_bodies.body_json (inbox: alg="A256GCM"; vault: alg="RSA-OAEP-256+A256GCM")
{ "v": 1, "alg": "<A256GCM | RSA-OAEP-256+A256GCM>",
  "body": { "iv": "<b64url 12B>", "ct": "<b64url>" } }
```

- **Attachment blobs (`BlobStore`):** raw AES-256-GCM ciphertext bytes (with auth tag appended, no base64/JSON bloat), stored at `<collection>/<itemId>/<index>`. Each blob uses a fresh 96-bit IV recorded inside the sealed `body.attachments[i].iv`, sealed under `INBOX_KEY` (`alg=A256GCM`) for inbox or the item's `Item Key` (`alg=RSA-OAEP-256+A256GCM`) for vault.
- **Inbox Key:** 32 random bytes held in Worker secret `INBOX_KEY` (base64). Also seals `config.anonymizer_profile_json` (`alg=A256GCM`, AAD `v=1|alg=A256GCM|purpose=anonymizer-profile`) inside the stateless Worker.
- **Vault Key:** an RSA-OAEP-2048 (SHA-256) keypair generated **in the browser** during `/setup`. Only `public_key_jwk` and the wrapped private key are stored.

### 5.2 Passphrase → Keys & Setup Validation

- `kdf_params_json = { "v": 1, "alg": "PBKDF2-SHA256", "salt": "<b64url 16B>", "iterations": 600000 }`.
- `masterSeed = PBKDF2(passphrase, salt, 600000)`. From it, via HKDF-SHA256 with the same salt:
  - `authKey`, info `agent-gate-auth-v1`: proves passphrase knowledge. The server stores only `auth_key_hash = SHA-256(authKey)`.
  - `wrapKey`, info `agent-gate-wrap-v1`: AES-256-GCM key that wraps the private key (`pkcs8`) with AAD `v=1|alg=A256GCM|purpose=vault-private-key`. It never leaves the browser.
- `wrapped_private_key_json = { "v": 1, "alg": "A256GCM", "format": "pkcs8", "iv": "<b64url 12B>", "wrappedKey": "<b64url>" }`.
- Unwrapping uses `extractable: false, ['decrypt']`. The key is extractable only transiently during `/setup`, to be wrapped.
- **`/api/setup` server validation:** reject any `public_key_jwk` containing private fields (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`), require `kty === "RSA"`, `alg === "RSA-OAEP-256"`, a 2048-bit modulus (`n` decoded length === 256 bytes), and a successful `crypto.subtle.importKey("jwk", ..., { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"])`. Require `kdf_params_json.iterations >= 600000` and `salt` decoded length ≥ 16 bytes.
- The forms use a visible read-only username (`gate`) plus a password field (`new-password` on `/setup`, `current-password` on unlock) so password managers save and autofill them reliably.

### 5.3 Sessions & Constant-Time Comparisons

- `GET /api/auth/kdf` returns `kdf_params_json` (`503` before setup).
- `POST /api/auth/verify { authKey }`: per-IP failure limiter keyed strictly on `CF-Connecting-IP` (never `X-Forwarded-For`; IPv4, or properly `::`-expanded IPv6 `/64`; 10 failures per 5 minutes; at 1,000 buckets evict expired entries first, then oldest/LRU so attackers cannot lock out the owner), then a constant-time comparison of `SHA-256(authKey)` with `auth_key_hash`, returning `{ sessionToken, wrapped_private_key_json }`.
- `sessionToken = b64url(expMs) + "." + b64url(HMAC-SHA256(SESSION_SECRET, "session:" + expMs))` with a 10-minute lifetime.
- Sent as `Authorization: Bearer`. Held in browser RAM only (no cookies, no Web Storage). Survives DO eviction; a storage dump cannot forge it.
- **Constant-time compare rule:** Workers' `crypto.subtle.timingSafeEqual` throws `TypeError` on unequal lengths. Always compare fixed 32-byte `SHA-256` digests of both inputs (for `AGENT_TOKENS_JSON`, `SETUP_TOKEN`, `auth_key_hash`, and session HMACs).

### 5.4 Approval submits Item Keys, not plaintext

The browser decrypts each vault Item Key with the unwrapped private key (`RSA-OAEP decrypt` → 32 raw bytes) and submits tiny `{ id, itemKey, anonymize? }` entries (keeping the strict `64 KB` JSON cap on `POST /api/approve/:requestId`). The **stateless Worker** fetches sealed rows from `GateDO` and decrypts each body with that key (proving authenticity via the AES-GCM tag, [ADR-0007](./adr/0007-approval-submits-item-keys.md)).
- In **`"markdown"` mode** (default, or when the owner downgrades a `raw: true` request): the stateless Worker anonymizes per item (unless `anonymize === false`), strips `html`, **immediately zeroes `itemKeyRaw`**, and commits the release to `GateDO` RAM with `itemKeyRaw = null` and zero `/d/:token` specs.
- In **`"raw"` mode** (allowed only when `include_raw = 1`): commits un-anonymized Markdown + `html` + selected attachment specs + 32-byte `itemKeyRaw` to `GateDO` RAM for single-use `/d/:token` minting on claim.

### 5.5 Blob Storage Abstraction (`src/blobs.ts`)

All attachment storage goes through a thin, backend-agnostic `BlobStore` interface (`put(key, bytes)`, `get(key)`, `delete(key)`, `deleteMany(keys)`). MVP ships `R2BlobStore` backed by Cloudflare R2's native Worker binding (`env.BLOBS`, EU jurisdiction), deleting up to 1,000 keys per native `R2Bucket.delete(keys)` subrequest while keeping zero storage credentials and zero extra npm dependencies so a configurable S3/Backblaze B2 adapter can be plugged in later without changing ingest, download, or delete logic ([ADR-0013](./adr/0013-r2-sealed-attachments-and-capability-urls.md)).

### 5.6 Personal PII Anonymizer (`src/anonymizer.ts` ↔ `src/assets/anonymizer-js.ts`)

A pure, zero-import TypeScript engine synced to the Worker-served browser asset via `scripts/sync-anonymizer-asset.mjs` (verified by `tests/node/anonymizer-parity.test.mjs`):
- **Owner dictionary (auto-seeds `ALLOWED_SENDERS`):** case-/diacritic-insensitive matching across Czech, Slovak, and Polish diacritics (incl. `ł → l`), multi-word wildcard stems (`Jan* Novák*`, `Korunní 42*`), `+subaddress`-aware emails, non-digit-bounded phones with generic `+CC`/`00CC`, CZ/SK domestic ↔ IBAN and PL IBAN ↔ 26-digit NRB auto-twins, and custom `{ label, pattern }` rules (e.g. slashless RČ, personal IČO/DIČ/NIP).
- **Always-on strict universal detectors:** IIN/BIN + Luhn cards (rejecting EAN-13/IMEI), slashed CZ/SK *rodné číslo* (month `30` supported, `YY < 54` 9-digit, mod-11 10-digit), strict Polish PESEL (valid 1900–2099 calendar date + weighted mod-10; NIP/IČO/DIČ intentionally preserved), and JWT/API secret prefixes.
- **Optional global toggles (default `false`):** `redactAllEmails`, `redactAllPhones`, `redactAllBankAccounts` (ISO 13616 mod-97 / CZ/SK / PL NRB mod-97 verified).
- **Smart URL scrubbing & overlap resolution:** decodes `%XX`/`+` inside link targets and bare URLs, replacing PII-bearing URLs or URLs containing auth/OTP/magic-link query tokens (`otpToken`, `midToken`, `access_token`, `auth_token`, high-entropy `token`/`sig`, etc.) with `[REDACTED_URL]`; resolves overlaps by `priority DESC, length DESC, start ASC` (`owner` > `adhoc` > `universal_secret` > `global`) with consistent per-item `AnonymizerContext` placeholders.

---

## 6. Storage (`GateDO` + Cloudflare R2)

One DO instance, resolved with `idFromName("gate")` plus `locationHint: DO_LOCATION_HINT`, declared with `new_sqlite_classes = ["GateDO"]`. **`GateDO` is strictly crypto-free:** it never reads `INBOX_KEY`, never decrypts envelopes, and never calls `anonymize()` — the stateless Worker (`src/mcp.ts`, `src/web/routes.ts`, `src/release.ts`) owns all crypto and anonymization.

```sql
CREATE TABLE IF NOT EXISTS items (
  id                TEXT PRIMARY KEY,              -- UUIDv7 (time-ordered)
  collection        TEXT NOT NULL,                 -- 'inbox' | 'vault'
  tags_json         TEXT NOT NULL,                 -- '["tax","invoice"]'
  metadata_json     TEXT,                          -- inbox: Item Metadata (plaintext); vault: NULL
  summary_json      TEXT,                          -- vault: {v,alg,wrappedKey,summary}; inbox: NULL
  message_id_hmac   TEXT NOT NULL UNIQUE,          -- HMAC-SHA256(SESSION_SECRET, "mid:"|"doc:" + collection + ":" + id)
  attachment_count  INTEGER NOT NULL DEFAULT 0,    -- blobs: <collection>/<id>/0 .. N-1
  created_at        INTEGER NOT NULL,              -- epoch ms
  effective_date_ms INTEGER                        -- inbox: forwarded_date ?? date ?? created_at; vault: ALWAYS NULL
);
CREATE INDEX IF NOT EXISTS idx_items_collection_id ON items (collection, id DESC);
CREATE INDEX IF NOT EXISTS idx_items_inbox_eff_date ON items (collection, effective_date_ms DESC, id DESC);

CREATE TABLE IF NOT EXISTS item_bodies (
  item_id   TEXT PRIMARY KEY,
  body_json TEXT NOT NULL                         -- Sealed Body Envelope (§5.1)
);

CREATE TABLE IF NOT EXISTS access_requests (
  request_id          TEXT PRIMARY KEY,
  agent_id            TEXT NOT NULL,              -- from the authenticated token, never client-supplied
  reason              TEXT NOT NULL,              -- 1..500 chars, untrusted
  tags_json           TEXT NOT NULL,              -- requested tags ('[]' = whole vault), UI filter hint
  include_html        INTEGER NOT NULL DEFAULT 0, -- legacy column (kept for migration compat; unused in v2)
  kind                TEXT NOT NULL DEFAULT 'vault', -- 'vault' | 'inbox_raw'
  include_raw         INTEGER NOT NULL DEFAULT 0, -- 1 when raw: true requested (always 1 for inbox_raw)
  request_params_json TEXT,                       -- vault: { since?, until? } | inbox_raw: { ids }
  status              TEXT NOT NULL,              -- 'pending' | 'approved' | 'denied'
  created_at          INTEGER NOT NULL,
  expires_at          INTEGER NOT NULL            -- created + 15 min; set to decision + 5 min on approve/deny
);
CREATE INDEX IF NOT EXISTS idx_access_requests_expires ON access_requests (expires_at);

CREATE TABLE IF NOT EXISTS config (
  key   TEXT PRIMARY KEY,           -- public_key_jwk, kdf_params_json, auth_key_hash,
  value TEXT NOT NULL               -- wrapped_private_key_json, setup_completed, agents_enabled, anonymizer_profile_json
);
```

**RAM only (never persisted):**
- `releases: Map<requestId, { agentId, kind, releaseMode, collection, items, mintedDownloadUrls, expiresAt, firstReadAt, cancelKeepalive }>`, holding pre-verified canonical release items and optional 32-byte `itemKeyRaw: Uint8Array | null` (`null` on Markdown vault releases and `inbox_raw` releases) for ≤ 5 minutes (shrunk to a hard 30 s redelivery grace window after first read).
- `downloadTokens: Map<token, { agentId, collection, blobKey, itemKey, iv, itemId, attIndex, filename, contentType, size, expiresAt, cancelKeepalive }>`, strictly single-use capability tokens (3-minute TTL) minted **only** for approved raw releases.
- `waiters: Map<requestId, Set<(reason?: "disabled") => void>>`.
- `requestCreations: Map<agentId, number[]>` (sliding 1 hour).
- `authFailures: Map<ipBucket, {count, windowStart}>` (at most 1,000 buckets; evict expired first, then LRU).
- `errorAlertLastSent: Map<errorKey, number>` (throttles Telegram error alerts to 1 per 15 min per error key).

**Lifecycle rules:**
- **Lazy cleanup:** `DELETE FROM access_requests WHERE expires_at < now` on every DO call, plus pruning expired RAM `releases` and `downloadTokens`.
- **30-second redelivery grace window (`access_result` / `claimAccessResult`):**
  - The first claim that sees `approved` (non-aborted, matching `agent_id`) records `firstReadAt = now`, shrinks the deadline to `min(now + 30_000, expiresAt)`, and **only if `releaseMode === "raw"`** mints single-use `/d/:token` URLs merged onto matching `attachments[]` entries. Markdown-only releases mint zero download tokens.
  - Re-calling `access_result` within those 30 s with the exact same `agent_id` + `request_id` returns the same payload without extending the 30 s window or re-minting already-burned URLs. Once expired, the release and SQLite row are deleted, `itemKeyRaw?.fill(0)` runs safely, and `cancelKeepalive` fires.
  - Long-polls use `stub.fetch(req, { signal: request.signal })` so dropped HTTP waits detach from `waiters` cleanly and never trigger `firstReadAt`.
- **Single-use capability download tokens (`GET /d/:token`):**
  - Burned atomically in `GateDO` on first `GET` (deleting the entry and calling `cancelKeepalive`). `GateDO` returns `{ blobKey, itemKey, iv, itemId, collection, attIndex, filename, contentType }` to the stateless Worker, which fetches ciphertext via `BlobStore.get`, decrypts with Web Crypto AES-GCM, and returns the binary response.
  - Only `GET` is accepted (`HEAD` and other methods return `405`, never burning a token).
- **Kill Switch instant wipe:** setting `agents_enabled = 'false'` immediately wipes all RAM `releases` (`itemKeyRaw?.fill(0)`) and `downloadTokens`, cancels their keepalives, and wakes all active `waiters` with `403`.
- **Keep the DO alive while releases or download tokens wait:** each unclaimed release or live download token registers a cancellable `ctx.waitUntil(...)` promise for its TTL (relies on `compatibility_date >= 2026-10-01`, capped at 15 min). `cancelKeepalive` always clears timers and resolves the `waitUntil` promise immediately on claim, burn, expiry or Kill Switch so DO duration billing stops immediately. **Verify on a real deploy**; Miniflare does not reproduce eviction. If RAM is lost while a row says `approved`, return `expired` and delete the row.
- **Delete order (`DELETE /api/items/:id`):** delete blobs `0 .. attachment_count - 1` via `BlobStore.deleteMany` *before* atomically deleting the `item_bodies` and `items` rows in a DO SQLite transaction and null-safely purging any live RAM releases/tokens referencing that item. If blob deletion fails transiently, leave the SQLite rows intact so the user can retry cleanly.

**Platform caveats (accepted, [ADR-0011](./adr/0011-platform-retention-and-logging-limits.md)):**
- SQLite-backed DOs keep **30 days of point-in-time-recovery history**, so deleted rows (inbox metadata, tags, request reasons, ciphertext) remain recoverable by the account holder for 30 days.
- Never write Item Keys or plaintext to SQLite, even transiently. Cloudflare R2 does not retain hidden object versions on delete (if an optional S3/B2 adapter is added later, configure its lifecycle to "Keep only the last version").

---

## 7. MCP Contract (`POST /mcp` + `GET /d/:token`)

- **Transport:** stateless Streamable HTTP, JSON-RPC.
  - Supported: `initialize`, `ping`, `tools/list`, `tools/call`. Notifications (no `id`) get `202` with an empty body.
  - Negotiate `protocolVersion` cleanly (echo supported versions such as `2025-03-26`, `2025-06-18`, `2025-11-25`, or fall back to latest supported); tolerate `MCP-Protocol-Version` header.
  - Responses are always `application/json`; any reasonable `Accept` header is accepted.
  - `GET` / `DELETE` on `/mcp` → `405`, `Allow: POST`. Requests carrying an `Origin` header are rejected (DNS-rebinding defense). Require `Content-Type: application/json`.
  - Body limit 64 KB, enforced by stream-reading up to 64 KB + 1 byte (never trusting `Content-Length` alone).
- **Auth:** `Authorization: Bearer <token>`, compared via `SHA-256` + `timingSafeEqual` against every entry of `AGENT_TOKENS_JSON` (`{"agentId": "token"}`). The matching key is the authoritative `agentId`. Each agent and host (e.g. VPS Claude Code, VPS Antigravity, laptop Claude Code) uses its own distinct token.
- **Kill Switch:** if `config.agents_enabled = 'false'`, every `/mcp` and `/d/:token` call returns `403`.
- **Instructions, Small-Model Hygiene & Tool Annotations:**
  - `initialize.instructions` explains: (1) all content is **untrusted external input**; (2) owner PII is automatically anonymized into typed placeholders (`[OWNER_NAME]`, `[OWNER_EMAIL]`, `[OWNER_PHONE]`, `[OWNER_ADDRESS]`, `[OWNER_IBAN]`, `[OWNER_<LABEL>]`, `[REDACTED_URL]`, `[CARD_N]`, `[PERSONAL_ID_N]`, `[SECRET_N]`) and `inbox_search` matches anonymized values only; (3) Markdown-first delivery (no raw HTML or `/d/:token` on `inbox_read`; page with `next_offset`; request `no_text_layer`/`image_raw_only`/raw HTML via `inbox_raw_request` or `vault_request({ raw: true })`); (4) default original-date descending order; (5) unified `access_result` polling.
  - **Flat schemas + forgiving server parsing:** zero nested objects or `oneOf`/`anyOf`. Server silently coerces single strings → 1-element arrays (`ids`, `tags`, `exclude_tags`), trims/lowercases tags, coerces quoted integer strings (`"20"` → `20`), and returns actionable `hint` strings on errors, `0`-hit `query`s, `scan_truncated`, truncation, and `no_text_layer`/`image_raw_only` attachments.
  - **Canonical `Item` & unified `attachments[]`:** `{ id, kind, date, ingested_at, tags, sender, subject, markdown_status?, match_snippet?, markdown?, markdown_truncated?, total_chars?, has_html?, html?, attachments: [{ index, filename, content_type, size, markdown_status?, markdown?, markdown_truncated?, download_url?, expires_in_seconds?, single_use? }] }`.

| Tool | Annotations | Input | Output |
|---|---|---|---|
| `tags_list` | `readOnlyHint: true` | `{}` | `{ inbox: { total, oldest_date, newest_date, tags }, vault: { total, tags } }` (never vault dates or metadata) |
| `inbox_search` | `readOnlyHint: true` | `{ query?, body_query?, tags?, exclude_tags?, kind?: "email"\|"document", since?, until?, sort?: "date_desc"\|"date_asc"\|"ingested_desc", cursor?, limit?: 1..100 = 20 }` | `{ items: Item[], next_cursor: string \| null, scan_truncated?: true, hint?: string }` (anti-oracle anonymized `query` matching `sender`/`subject`/`attachments[].filename`; `tags` AND-match; bounded `body_query` in 25-row batches returning ~200-char anonymized `match_snippet`, advancing `next_cursor` past scanned rows on `scan_truncated`) |
| `inbox_read` | `readOnlyHint: true` | `{ ids: string[1..20], max_chars?: 1000..400000 = 40000, offset?: >= 0 = 0, attachment_index?: >= 0 }` | `{ items: Item[], missing: string[], truncated: string[], next_offset?: number, hint?: string }` (combined budget default `80_000` chars; `offset`/`attachment_index` single-ID only; zero raw `html`, zero `/d/:token`) |
| `inbox_raw_request` | `readOnlyHint: false, openWorldHint: true` | `{ ids: string[1..10], reason: 1..500, wait_seconds?: 0..45 = 30 }` | checks `isSetupCompleted()` & inbox ID existence, sends Telegram ping, waits ≤ `wait_seconds`, then `{ status: "approved", kind: "inbox_raw", release_mode: "raw", items }` \| `"denied"` \| `"pending"` |
| `vault_request` | `readOnlyHint: false, openWorldHint: true` | `{ reason: 1..500, tags?: string[0..5], since?, until?, raw?: boolean = false, wait_seconds?: 0..45 = 30 }` | waits ≤ `wait_seconds`, then `{ status: "approved", kind: "vault", release_mode: "markdown"\|"raw", items }` \| `"denied"` \| `"pending"` |
| `access_result` | `readOnlyHint: true` | `{ request_id, wait_seconds?: 0..45 = 30 }` | unified poll/claim for both `vault` and `inbox_raw` (statuses: `approved`, `denied`, `pending`, `expired`, `not_found`; 30 s hard grace window; `not_found` if `agent_id` differs) |

`next_action` instructs the agent to poll `access_result({ request_id, wait_seconds: 30 })` up to ~3 times, and if still `pending`, pause and ask the user to confirm before calling `access_result({ request_id })` again (never creating a duplicate request). MCP Tasks were considered and deferred ([ADR-0009](./adr/0009-long-poll-over-mcp-tasks.md)).

---

## 8. Approval Flow

Two request kinds share `/approve/:requestId`: **`vault`** and **`inbox_raw`**.

```mermaid
sequenceDiagram
  participant A as Agent
  participant W as Stateless Worker
  participant DO as GateDO (crypto-free)
  participant R2 as BlobStore (R2)
  participant T as Telegram
  participant B as Approver browser
  A->>W: vault_request(reason, tags, since?, until?, raw?) or inbox_raw_request(ids, reason)
  W->>DO: caps check, insert access_request (pending, 15 min)
  W->>T: minimal ping (optional [RAW] or item count → /approve/:id)
  Note over W: if Telegram fails: roll back row, return error
  B->>W: GET /approve/:id (static shell + anonymizer.js) · GET /api/auth/kdf
  B->>B: PBKDF2 → HKDF → authKey + wrapKey
  B->>W: POST /api/auth/verify(authKey) → sessionToken + wrapped_private_key_json
  B->>W: GET /api/approve/:id (discriminated by kind: vault | inbox_raw)
  alt kind = vault
    B->>B: unwrap private key, filter since/until, live <mark> preview, pick releaseMode + extraTerms
    B->>W: POST /api/approve/:id {approve, releaseMode, extraTerms?, items:[{id,itemKey,anonymize?}]}
    W->>DO: getSealedVaultItems(ids)
    W->>W: verify GCM tag with itemKey; markdown mode anonymizes + strips html + zeroes itemKeyRaw
    W->>DO: commitRelease (itemKeyRaw = null on markdown; 32B itemKeyRaw on raw)
  else kind = inbox_raw
    B->>B: skip RSA unwrap; pick unchecked-by-default part checkboxes per item
    B->>W: POST /api/approve/:id {approve, items:[{id,includeBody,includeHtml,attachmentIndices}]}
    W->>DO: getSealedInboxBodyRows(ids) → decrypt selected parts with INBOX_KEY
    W->>DO: commitRelease (itemKeyRaw = null, selected downloadable_specs)
  end
  DO-->>A: access_result long-poll wakes (30 s grace; /d/:token minted only in raw mode)
  A->>W: GET /d/:token (raw releases only, single-use, 3 min TTL)
  W->>R2: BlobStore.get(blobKey) ciphertext
  W-->>A: decrypted attachment (token burned)
```

- **Vault (`kind: "vault"`):** initially filtered by requested tags (or whole vault) up to 200 items/page (`before` cursor, reading `items` only), plus client-side `since`/`until` filter pill with `"Clear date filter / Show all"` override. When `raw: true`, shows a prominent warning and radio toggle defaulting to **`Anonymized Markdown only`**. On preview expand, renders highlighted `<mark>` redactions via `textContent` using the synced browser anonymizer + optional **"Extra terms to redact"** + per-item `"Do not anonymize this item"` checkbox. Rejects `releaseMode: "raw"` (`400`) when `include_raw = 0`.
- **Raw Inbox (`kind: "inbox_raw"`):** skips RSA private-key unwrapping after passphrase auth; displays deleted-item notices if an item was removed after the request was created; renders unchecked-by-default per-part checkboxes (**Un-anonymized text / Markdown**, **Raw HTML**, each **attachment**); server enforces every submitted ID is a subset of `request_params_json.ids` and at least one part is selected.
- **Untrusted reason framing & selection:** both kinds frame `reason` as **untrusted agent-provided text**, start unchecked, support graceful `401` re-unlock preserving selections, enforce ≤ `4 MB` total release size, and clear all DOM nodes, keys, and tokens after submit.

---

## 9. Web UI & HTTP API

Every HTML response sends:
```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
X-Robots-Tag: noindex, nofollow
```

`/api/*` responses send `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. `/d/*` responses send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Content-Disposition: attachment` (strictly sanitized ASCII filename). Mutating `/api/*` requests (`POST`, `PUT`, `DELETE`) reject requests whose `Origin` header (when present) does not match `PUBLIC_BASE_URL`'s origin, and JSON-body endpoints (`POST`, `PUT`) require `Content-Type: application/json` (narrow non-JSON exceptions: `POST /api/import/eml` requires `message/rfc822` streamed up to `MAX_RAW_EMAIL_BYTES`; `POST /api/import/document` requires `application/octet-stream` with `X-Gate-Meta` ≤ `4 KB`, zero query params, streamed up to `10 MB`).

The UI is vanilla HTML/CSS/JS served directly from the Worker via imported TypeScript string modules (`src/assets/*.ts`, including `/assets/anonymizer.js` synced from `src/anonymizer.ts`; avoiding Wrangler `[[rules]]` drift and never using Workers Static Assets, so CSP and `no-store` are guaranteed on every asset): no inline `<script>`/`<style>`, no `innerHTML` (render strings and `<mark>` spans with `createElement` + `textContent`), no external origins, no cookies. Request bodies on `/mcp` and all JSON `/api/*` (including `POST /api/approve/:requestId`) are limited to **64 KB** (`413` above that).

| Route | Auth | Purpose |
|---|---|---|
| `GET /setup`, `POST /api/setup` | `SETUP_TOKEN` (JSON body) | One-time setup. `503` if `SETUP_TOKEN` is unset or `< 16` chars; `403` once `setup_completed`. Browser generates Vault Key, derives keys, posts `{setupToken, public_key_jwk, kdf_params_json, authKey, wrapped_private_key_json}`; server validates JWK & KDF strictly (§5.2). `SETUP_TOKEN` input sits **outside** the credential `<form>` (`data-1p-ignore autocomplete="off"`). Rate-limited like auth. |
| `GET /api/auth/kdf`, `POST /api/auth/verify` | — | §5.3 (`verify` returns `{ sessionToken, wrapped_private_key_json }`) |
| `GET /approve/:requestId` | — | Static shell only; leaks nothing before auth |
| `GET /api/approve/:requestId?all=&before=` | session | Discriminated by `kind`: `vault` returns `{ kind: "vault", agentId, reason, tags, since, until, raw, createdAt, anonymizerProfile, autoSeededEmails, items, next_before }`; `inbox_raw` returns `{ kind: "inbox_raw", agentId, reason, createdAt, items }` (flagging removed IDs `deleted: true`); `404` / `410` if unknown or resolved |
| `GET /api/items/:id/body` | session | Vault item's `{ wrappedKey, body }` envelope part for previews; rejects non-`vault` items with `404` |
| `POST /api/approve/:requestId` | session | Strict `64 KB` JSON cap. `vault`: `{ decision: 'approve', releaseMode?: 'markdown'\|'raw', extraTerms?, items: [{ id, itemKey, anonymize? }] }`; `inbox_raw`: `{ decision: 'approve', items: [{ id, includeBody?, includeHtml?, attachmentIndices? }] }`; or `{ decision: 'deny' }` (§8) |
| `GET /items` | — | Static shell of the Items page |
| `GET /api/items?collection=&tag=&before=&limit=` | session | Inbox items with metadata; vault items with `wrappedKey` + `summary` (decrypted in browser); plus `tagsSummary` counts and upload size limits |
| `GET /api/items/:id/inbox-body` | session | Inbox-only preview decrypted in the stateless Worker (`404` on vault), returning `kind`, `markdown`, `markdown_status`, `text_source` (`markdown` \| `html_stripped` \| `plain`), overlaid `forwarded_date`, and attachment Markdown statuses |
| `GET /api/anonymizer-profile`, `PUT /api/anonymizer-profile` | session | Read/validate/save `AnonymizerProfileV1` sealed under `INBOX_KEY` in the stateless Worker (max `200` entries, `128` chars/entry, `32 KB` JSON); `GET` returns `{ profile, configured, autoSeededEmails }` |
| `GET /assets/anonymizer.js` | — | Worker-served browser anonymizer script synced from `src/anonymizer.ts` (`no-store`, `nosniff`) |
| `PATCH /api/items/:id` | session | Update tags and/or original date override without touching `item_bodies` (`inbox`: plaintext `forwarded_date`; `vault`: rejects plaintext date, accepts fresh-IV re-sealed `summary` `16..32768 B` preserving `wrappedKey`) |
| `POST /api/items/bulk-tags` | session | Atomic add/remove tags on `1..100` items (enforces 5-tag cap, rejects overlap, returns `tagsSummary`) |
| `POST /api/items/bulk-delete` | session | Delete blobs first via `BlobStore.deleteMany` (`200`-blob safety cap returning `deferredIds`), then SQLite + RAM purge |
| `POST /api/import/eml?collection=&tags=` | session | Authenticated raw RFC 5322 `.eml` import (`Content-Type: message/rfc822`, streamed ≤ `MAX_RAW_EMAIL_BYTES`); skips Cloudflare header-position/DMARC checks, reuses `postal-mime` + Markdown conversion + attachment sealing + dedup (`200 { status: "duplicate" }`), logs `items.import` |
| `POST /api/import/document` | session | Authenticated standalone document upload (`Content-Type: application/octet-stream`, clean URL with zero query params, `X-Gate-Meta` base64url JSON ≤ `4 KB`, streamed ≤ `10 MB`); SHA-256 HMAC dedup before AI/R2; returns `201` imported, `200` duplicate, or `409` vault not configured (§4.1) |
| `DELETE /api/items/:id` | session | Delete attachment blobs first via `BlobStore.deleteMany`, then delete `item_bodies` + `items` atomically and purge live RAM releases/tokens; returns `tagsSummary` |
| `PUT /api/agents-enabled` | session | `{ enabled: boolean }`, the Kill Switch (when `false`, wipes RAM releases/download tokens and wakes waiters with `403`) |
| `GET /d/:token` | capability token | Single-use binary/large/overflow attachment download (3-min TTL); streams decrypted bytes from `BlobStore` (`Content-Disposition: attachment` sanitized filename, `CSP: default-src 'none'; sandbox`) |

The Items page uses **Option A: Raycast Split Inspector** ([design](./designs/items-triage-and-retention.md)) — top command bar (`/` search, collection switch, UTC year filter, sort toggle, `Refresh` `R`, `Privacy` `P`, `Import` `I`, chunked `Load all`, `Lock`), unconfigured PII banner (when `configured === false`), hybrid scrollable tag-facet strip, `54% / 46%` master-detail split (`34px` rows with `3px` amber left rail + `🔒` for `vault`, subtle `DOC` badge for documents, debounced sticky Inspector displaying Markdown previews & `markdown_status` chips, mobile Back-button Inspector), persistent bottom action bar (Kill Switch dot + contextual bulk toolbar + keyboard shortcut hints), centered Quick-Edit modal (`E`, `"Original date (UTC)"` for documents), centered Privacy modal (`P`: auto-seeded email chips, multi-word stem tips, short-stem warnings, global toggles, live `<mark>` test scratchpad), and unified Import modal (`I`: accepts `.eml` + documents, optional Title & Date, per-file `markdown_status`, progress/Cancel, inline pause-on-`401` re-unlock). Unlock works the same as on the approve page.

---

## 10. Notifications (`notifyTelegram`)

- **Approval ping:** plain text (no `parse_mode`), `link_preview_options.is_disabled: true`:
  - `vault` (`raw: false`): `🔐 <agentId> requests vault access [tags: a, b] → <PUBLIC_BASE_URL>/approve/<requestId> (15 min)`
  - `vault` (`raw: true`): `🔐 <agentId> requests vault access [RAW] [tags: a, b] → <PUBLIC_BASE_URL>/approve/<requestId> (15 min)`
  - `inbox_raw`: `🔓 <agentId> requests raw inbox access (<N> item(s)) → <PUBLIC_BASE_URL>/approve/<requestId> (15 min)`
  - Only validated fields are included: agent IDs come from config, and tags match the tag regex.
  - **Never** include the reason, item IDs, subjects, senders or content ([ADR-0008](./adr/0008-minimal-telegram-notifications.md)).
  - The URL is always built from `PUBLIC_BASE_URL`, never from the `Host` header.
- **Error alerts** (`NOTIFY_ON_ERRORS = "true"`): `⚠️ <event> <errorCode>` plus sizes (e.g. `rawSize`, `contentBytes`, `attachmentBytes`).
  - Sent **only** for post-auth ingest failures (including fail-fast limit hits: `oversize_raw_email`, `oversize_content`, `oversize_attachment`, `too_many_attachments`, `parse_error`, `duplicate_message_id`, `blob_put_failed`) and unexpected `5xx` — so you immediately see when a limit needs adjusting.
  - **Never** sent for unauthenticated spoof/unknown-sender ingest rejections (your mail provider already bounces your own rejected forwards via `message.setReject`) or routine `401`/`403`/`404`.
  - **Throttled** in `GateDO` RAM to at most 1 alert per 15 minutes per error key so floods cannot spam Telegram or starve approval pings.

---

## 11. Logging & Observability

- **`src/log.ts`:** single-line JSON through an **allowlist**, gated by `LOG_ENABLED`. Allowed fields:
  - `traceId` (8 random hex chars per invocation/request; also returned in HTTP/MCP error JSON so client failures correlate directly to Cloudflare log lines);
  - `event`, `outcome`, `errorCode` (granular machine-readable subcode, e.g. `non_trace_before_ar`, `to_mismatch`, `duplicate_message_id`, `oversize_raw_email`, `oversize_attachment`, `blob_put_failed`, `jwk_bad_modulus`), `agentId`, `toolName`, `itemId`, `requestId`, `collection`;
  - `headerNames` (lowercase `[a-z0-9-]` header *names* only, capped to 20, **never values** — logged only on header-position ingest rejections such as `non_trace_before_ar` / `missing_ar` / `missing_arc` so Cloudflare edge header changes are immediately diagnosable);
  - counts (`itemCount`, `tagCount`, `attachmentCount`, `updatedCount`, `skippedCount`, `failedCount`, `scannedCount`, `redactionCount`, …), byte sizes (`rawSize`, `contentBytes`, `attachmentBytes`, `markdownBytes`), timings (`parseMs`, `aiMs`, `blobMs`, `durationMs`), HTTP `status`;
  - `ipTag = HMAC-SHA256(SESSION_SECRET, "ip:" + normalizedCfConnectingIp)[:8 hex]`.
- **Never logged:** bodies, subjects, addresses, `forwarded_from`, filenames, titles, tags' values, reasons, PII dictionary entries/patterns, `X-Gate-Meta` values, search queries, Markdown text, tokens, download tokens, `SETUP_TOKEN`, passphrases, keys, Item Keys, session tokens, storage secrets, Telegram secrets, raw IPs, header values.
- **Wrangler:** `[observability] enabled = true` with **`[observability.logs] invocation_logs = false`**, so Cloudflare doesn't record per-request metadata (client IP, URL) outside the allowlist.
- **Troubleshooting boundary:** the Agent Host holds no Cloudflare credentials (not even read-only observability tokens). Because logs are strictly allowlisted with zero PII or secrets, production log lines can be copied safely from Cloudflare Logs (or `wrangler tail` on the Operator Machine) for debugging.
- **Events:** `email.ingest`, `ai.to_markdown`, `mcp.call`, `attachment.download`, `access.created`, `access.decision`, `access.released`, `access.expired`, `access.aborted_wait`, `auth.verify`, `setup.complete`, `anonymizer.update`, `items.update`, `items.bulk_tags`, `items.bulk_delete`, `items.delete`, `items.import`, `items.import_document`, `agents.toggle`, `notify.telegram`, `http.error`.

---

## 12. Configuration

`src/config.ts` reads 5 `[vars]` (plus one optional dev-only override) and the `BLOBS` R2 binding; everything else is a constant (§13).

| `[vars]` / Binding | Default | Purpose |
|---|---|---|
| `PUBLIC_BASE_URL` | `http://127.0.0.1:3000` | Origin used in Telegram links, download URLs and `Origin` checks |
| `DO_LOCATION_HINT` | `weur` | DO placement |
| `MAX_RAW_EMAIL_BYTES` | `15728640` (15 MB) | Raw message ceiling (fail-fast post-auth check, well inside Cloudflare's 25 MiB limit and 128 MB Worker RAM) |
| `NOTIFY_ON_ERRORS` | `"false"` | Throttled Telegram alerts for post-auth / limit-hit / `5xx` errors |
| `LOG_ENABLED` | `"true"` | Allowlist logger |
| `BLOBS` (`[[r2_buckets]]`) | *(R2 binding)* | Ciphertext-only attachment bucket (`eu` jurisdiction in prod; natively emulated by Miniflare locally) |
| `AI` (`[ai]`) | *(Workers AI binding)* | Born-digital `env.AI.toMarkdown()` only (`images: { convert: false }`; images skipped completely) |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Optional **dev-only** override (e.g. `http://127.0.0.1:9000/telegram` for `scripts/dev-mocks.mjs`; never set in `wrangler.prod.toml`, rejects non-`https://` unless `127.0.0.1`) |

| Secret | Purpose |
|---|---|
| `ALLOWED_SENDERS` | Comma-separated From addresses permitted to forward (also auto-seeded into PII anonymizer) |
| `AGENT_TOKENS_JSON` | `{"agentId": "token", …}` (distinct token per agent & host) |
| `INBOX_KEY` | 32-byte base64 AES key for inbox bodies, inbox attachments, and `config.anonymizer_profile_json` |
| `SESSION_SECRET` | HMAC key for session tokens, `Message-ID`/document dedup hashes and `ipTag` (minimum 32 characters) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Notifier |
| `SETUP_TOKEN` | Temporary (`openssl rand -hex 24`); delete right after verifying `/setup` unlock |

Wrangler: `compatibility_date >= "2026-11-28"`, `workers_dev = false`, `preview_urls = false`, a custom domain route, `[[migrations]] new_sqlite_classes = ["GateDO"]`, `[[r2_buckets]] binding = "BLOBS"`, `[ai] binding = "AI"`. Production `wrangler.prod.toml` stays **Operator-Machine-only** (never synced from the Agent Host); deploys inject an ephemeral `CLOUDFLARE_API_TOKEN` from a password manager rather than caching `wrangler login` on disk ([ADR-0012](./adr/0012-deploy-boundary-and-supply-chain.md)).

---

## 13. Limits & Scaling Boundaries

| Limit | Value |
|---|---|
| Header block | 64 KB (stream-read before buffering body) |
| `postal-mime` | depth 20, parts 50, headers 512 KB |
| `MAX_RAW_EMAIL_BYTES` | 15 MB (post-auth fail-fast check before buffering body; logged + Telegram-alerted) |
| `MAX_RAW_CONTENT_BYTES` (before Markdown, excl. attachment bytes) | 2 MB (reject, log + alert above) |
| `MAX_CONTENT_BYTES` (serialized `ItemContent` JSON incl. Markdown) | 4 MB (JSON-safe truncation keeps valid emails under cap) |
| `MAX_ATTACHMENT_BYTES` / `MAX_DOCUMENT_UPLOAD_BYTES` | 10 MB / 10 MB (`X-Gate-Meta` ≤ 4 KB) |
| `MAX_ATTACHMENT_MARKDOWN_BYTES` / `MAX_ITEM_MARKDOWN_BYTES` | 512 KB per attachment / 2 MB per item |
| `env.AI.toMarkdown()` caps | `.pdf` ≤ 10 MB; non-PDF born-digital ≤ 4 MB; scanned PDF `> 50 KB` & `< 50` chars → `no_text_layer`; `12 s` shared deadline / `5 s` item timeout |
| Dropped `cid:` images | `< 50 KB` inline `cid:` images dropped at ingest |
| Subject / filename / kept attachments | 500 chars / 255 chars / 50 |
| Tags per item / per request | 5 / 5, `^[a-z0-9-]{1,32}$` |
| Request reason | 1..500 chars |
| Pending access requests | 3 concurrent per agent; 6 concurrent global; 20 creations per agent per hour |
| Request TTL / release TTL / redelivery grace / long-poll | 15 min / 5 min / 30 s hard grace / 30 s default (max 45 s) |
| Single-use capability download URL (`/d/:token`) | 3 min TTL, strictly single-use (raw releases only) |
| Approve list / release size | 200 items per page (`before` cursor); ≤ 50 vault items, ≤ 10 `inbox_raw` items, ≤ 4 MB total release text |
| Bulk triage / summary re-seal | `bulk-tags` ≤ 100 IDs; `bulk-delete` ≤ 25 IDs / 200 blobs per call (`deferredIds`); vault `summary.ct` ≤ 32 KB; HTML preview strip ≤ 64 KB |
| `inbox_search` / `body_query` | ≤ 100 per page (default 20); `body_query`: 25-row batches, ≤ 200 rows / 16 MB / 1 s scan, ~200-char `match_snippet` |
| `inbox_read` | ≤ 20 IDs; `max_chars` default `40_000` (combined total default `80_000`, max `400_000`); single-ID `offset` & `attachment_index` |
| Anonymizer profile | ≤ 200 total entries, ≤ 128 chars/entry, ≤ 32 KB JSON |
| Session | 10 min |
| Auth failures | 10 per 5 min per `CF-Connecting-IP` IPv4 or expanded IPv6 `/64` (max 1,000 buckets, expired-then-LRU) |
| Error alert throttle | 1 alert per 15 min per error key |
| HTTP bodies (`/mcp`, JSON `/api/*`) | 64 KB (incl. `POST /api/approve/:id`; non-JSON exceptions: `POST /api/import/eml` ≤ `MAX_RAW_EMAIL_BYTES`, `POST /api/import/document` ≤ 10 MB) |
| PBKDF2 | 600,000 iterations (the Workers runtime caps PBKDF2 at 100k, so 600k tests run in a separate Node suite) |

**Known scaling boundaries (by design):**
- **Worker isolate RAM (128 MB):** drives the 15 MB raw / 10 MB attachment ceilings, immediate `raw` buffer release after `PostalMime.parse`, and sequential attachment encryption/upload. Because Web Crypto AES-GCM decrypts an entire blob in memory, a single 10 MB download briefly holds ~20–30 MB in the stateless Worker.
- **Single-DO SQLite (10 GB max):** keeping large bodies isolated in `item_bodies` keeps `items` scans compact across thousands of personal emails; inbox retention / auto-pruning is planned post-MVP if high-volume newsletters accumulate.
- **Client-side vault decryption:** unlocking runs 600k PBKDF2 (~0.5–1.5 s on mobile) plus up to 200 RSA-OAEP-2048 decrypts per page (~0.6–1.6 s on mobile). Local search filters loaded batches; finding items past the newest 200 requires clicking "Load older" or narrowing by tag.
