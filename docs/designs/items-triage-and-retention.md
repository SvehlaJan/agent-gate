# Design Doc: Items Triage & Original Forwarded Dates

**Status:** Aligned & Ready for Implementation
**Date:** 2026-12-25
**Scope:** Bulk-forward readiness, original-date extraction & override, single/bulk tag editing & deletion, HTML-only safe text previews, and `/items` UI overhaul (Option A: Raycast Split Inspector). *(Automated `inbox` retention is explicitly postponed — see §2 Non-Goals.)*
**Related docs:** [ARCHITECTURE.md](../ARCHITECTURE.md) · [MVP_PLAN.md](../MVP_PLAN.md) · [ADRs](../adr/README.md)

---

## 1. Executive Summary & System Context

This document is self-contained for implementation and review.

### What `agent-gate` is
`agent-gate` is a personal, single-owner Cloudflare Worker + single SQLite-backed Durable Object (`GateDO`) + EU Cloudflare R2 attachment bucket (behind a `BlobStore` interface in `src/blobs.ts`) that gives AI agents:
1. **`inbox` collection (`inbox[+tag…]@…`):** low-sensitivity mail (newsletters, eshop orders, calendar invites). Plaintext metadata in SQLite `items.metadata_json`; bodies sealed with Worker secret `INBOX_KEY` (AES-256-GCM) in `item_bodies.body_json`; attachments sealed in R2. Agents list/read freely via MCP.
2. **`vault` collection (`vault[+tag…]@…`):** sensitive mail (tax/medical invoices, personal correspondence). Bodies, summaries (`items.summary_json`), and R2 attachments are sealed at ingest to a per-item 32-byte `Item Key` wrapped with the Approver's browser-generated RSA-OAEP-2048 public key. Agents see active tag names and counts only (`tags_list`), never subjects, metadata, or contents, until a human unlocks `/approve/:id` in the browser and submits decrypted `Item Key`s.

### Hard Invariants (must hold for every change in this design)
1. **Deploy boundary:** no Cloudflare credentials, storage credentials, or `wrangler.prod.toml` on the Agent Host.
2. **No plaintext bodies or keys at rest:** all bodies and attachment blobs are AES-256-GCM sealed; vault private key is stored only wrapped; `Item Key`s and download tokens live in `GateDO` RAM only.
3. **Ingest fails closed:** header-first streaming (64 KB cap), Cloudflare header-position verification, `postal-mime` cross-checks, and HMAC `Message-ID` dedup.
4. **Vault release needs a human:** agents cannot see vault metadata or pre-approve items.
5. **Web UI hygiene:** strict CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`), Worker-served `/assets/*` via `src/assets/*.ts`, no inline `<script>`/`<style>`, no `innerHTML` (`textContent` only), no external origins, no cookies/Web Storage, `no-store` everywhere, `Origin` + `Content-Type: application/json` guards on mutating `/api/*`.
6. **All content is untrusted:** subjects, bodies, senders, filenames, tags, and agent reasons are rendered as plain text only.
7. **Allowlist-only logging:** `src/log.ts` only, `invocation_logs = false`, zero PII/content/secrets/raw IPs.

### Problem Statement
The owner wants to bulk-forward **hundreds** of historical eshop purchase receipts (`inbox`) and tax/personal invoices (`vault`) in batches via email. Storage and ingest already scale cleanly (10 GB DO SQLite, 10 GB free EU R2, streaming header verification, 1-per-15-min throttled Telegram error alerts), but three concrete gaps block real-world use:
1. **Flattened dates:** forwarding a 2023 email today sets both `created_at` (ingestion time / UUIDv7 ordering) and `headers.date` to *today*. `src/ingest/forward.ts` currently extracts `forwarded_from` only, not the original date.
2. **No editing:** mistagged or date-less forwarded items cannot be corrected without deleting and re-forwarding.
3. **`/items` does not scale to 300–500 rows:** loads 50/page, client-side search scans only already-loaded rows, tag filtering is a raw text input with no counts, there is no body preview on `/items`, and there are no bulk actions.

---

## 2. Goals & Explicit Non-Goals

### Goals
- Parse the original email date from forwarded headers into a separate `forwarded_date` field at ingest (never failing ingest if parsing misses), and allow manual date override in `/items` overlaid consistently across all read paths.
- Update `inbox_list` `since`/`until` to filter directly on the effective original date (`forwarded_date ?? created_at`).
- Support single-item tag/date editing and bulk tag add/remove + subrequest-safe bulk delete on `/items`.
- Make `/items` fast and scannable for 300–500 items using **Option A: Raycast Split Inspector** (high-density Raycast-style command window with top command bar, slim tag-facet strip, 54/46 master-detail split with `34px` rows and live sticky right Inspector, `3px` amber left rail + `🔒` for `vault`, persistent bottom action bar with Kill Switch & bulk actions, keyboard navigation `j`/`k`/`x`/`e`/`/`/`l`, and mobile Back-button inspector).
- Add clickable tag chips with counts (hybrid server/in-memory filtering), year filter, sort toggle (`Original date` vs. `Ingested date`), safe plain-text body preview (including HTML-only fallback) for both collections, and **Load all** with a chunked vault-decrypt progress bar.

### Explicit Non-Goals (including postponed scope)
- **Automated `inbox` retention (postponed):** per-tag TTL rules (`inbox_retention_json`), `/api/retention*`, Retention modal, Cloudflare Cron Trigger (`crons`), `scheduled()` export, sweep engine, and `retention.*` log events are **deferred** to the backlog. The owner will manage cleanup manually via `/items` bulk actions.
- **No browser-side `.eml`/PDF bulk upload yet:** historical migration uses email forwarding batches for now; direct zero-knowledge browser upload remains a separate backlog item.
- **No collection moves (`inbox` ↔ `vault`):** collection remains immutable after ingest (avoids cross-collection key-envelope migration and accidental vault downgrade).
- **No server-side vault search:** preserves zero-knowledge vault at rest.
- **No browser PDF rendering:** previews show decrypted plain text (or stripped HTML-only fallback) and attachment filenames/MIME/sizes only.
- **No SQLite schema migrations:** reuses the existing 4 tables (`items`, `item_bodies`, `access_requests`, `config`).
- **No `innerHTML`, `DOMParser`, external CDNs, or new runtime npm dependencies:** `postal-mime` remains the sole runtime dependency.

---

## 3. Key Design Decisions & Rejected Alternatives

| Decision | Chosen Approach | Rejected Alternative(s) & Why |
| :--- | :--- | :--- |
| **Original date field** | Add optional `forwarded_date?: string \| null` (ISO-8601 UTC) alongside `created_at` and `headers.date`. | Overwriting `created_at` breaks UUIDv7 cursor ordering and audit timestamps. Overwriting `headers.date` mutates ingested evidence. |
| **Vault date override (ZK)** | Browser decrypts `summary_json` with existing `Item Key`, updates `forwarded_date`, re-seals with the **same `Item Key` + fresh 12-byte IV (`!== existing.summary.iv`) + identical AAD**, round-trip decrypt-verifies locally, and sends `{ tags?, summary? }`. Server keeps `wrappedKey` verbatim and rejects plaintext `forwarded_date` on `vault`. | Storing a plaintext override column on `items` for `vault` rows would violate Hard Invariant #2 (leaking invoice/medical purchase dates to storage/PITR). |
| **Body immutability & `forwarded_date` overlay** | `PATCH /api/items/:id` updates `items.metadata_json` (`inbox`) or `items.summary_json` (`vault`) only — never rewrites `item_bodies` or `headers.date`. **All read paths overlay the authoritative override:** `inbox_read` and `GET /api/items/:id/inbox-body` overlay `items.metadata_json.forwarded_date`; vault `submitDecision` also decrypts `items.summary_json` (using the already-submitted `Item Key`) to overlay the edited `forwarded_date` onto released vault items. | Rewriting `item_bodies` on every date tweak loads/re-seals multi-MB blobs inside `GateDO`, risking memory spikes and losing original header evidence. Leaving `content.forwarded_date` stale after an edit causes confusing divergence between list and read responses. |
| **`inbox_list` `since`/`until` semantics** | Filter directly on effective original date (`forwarded_date ?? created_at`). No backwards-compatibility split needed because no production data exists yet. | Adding duplicate `sent_since`/`sent_until` params adds schema surface for zero live callers. |
| **HTML-only email previews** | `inbox`: server-side tag-stripped plain-text fallback (capped at `64 KB`) returned by `/inbox-body` when `text` has `< 200` trimmed chars and `html` is non-empty. `vault`: tiny DOM-free client-side tag-stripper (no `DOMParser`/`innerHTML`) for HTML-only emails in `/items` and `/approve`. Both render strictly via `textContent`. | Returning raw `html` risks accidental unsafe rendering; omitting any fallback leaves HTML-only eshop receipts blank during triage. |
| **Bulk-delete subrequest safety** | Add `deleteMany(keys: string[])` to `BlobStore` (`src/blobs.ts`, backed by native `R2Bucket.delete(keys)` — 1 subrequest per item), batch `getItemsDeleteInfo` into 1 DO RPC, and enforce a **`200`-blob safety cap** per `POST /api/items/bulk-delete` call returning `deferredIds` so the UI loops cleanly. Single and bulk delete also purge matching live RAM `releases` / `downloadTokens`. | Up to `25` items × `50` attachments = `1,250` single-key `delete()` calls exceeds Workers Paid's 1,000 subrequest limit and crashes mid-batch. |
| **Tag chips & collection filtering before "Load all"** | **Hybrid:** while `!allLoaded`, clicking a tag chip or collection tab fetches `GET /api/items?collection=...&tag=...&limit=200` from the server; once "Load all" finishes (`allLoaded === true`), switching filters is instant in memory. Mutations return fresh `tagsSummary` so chip counts never drift. | Purely client-side filtering on the initial 50 rows silently hides matching older items (e.g. showing 3 of 42 `#tax` items). |
| **Inbox preview route** | Add dedicated `GET /api/items/:id/inbox-body` (inbox-only, `404` on vault). | Relaxing `GET /api/items/:id/body` to accept `inbox` items would weaken `/approve/:id`'s vault-only isolation guarantee and existing tests. |
| **UI layout & visual system** | **Option A: Raycast Split Inspector:** `54%` dense `34px` list / `46%` sticky live Inspector, obsidian `#111318` + coral `#ff6363` accent (with crisp light-mode counterpart), amber `#f59e0b` strictly reserved for the `3px` vault rail (`box-shadow: inset 3px 0 0 0 var(--warn)`) + `🔒` + untrusted warnings, zero `Col.` column, mobile Back-button inspector sheet. | Single-column accordion preview causes constant vertical layout jump during rapid triage; left tag rail uses permanent horizontal space better spent on the live Inspector; `[vault]` pills and a `Col.` column waste width on every row. |

---

## 4. Detailed Technical Specification

### 4.1 Data Model & Backwards Compatibility (Zero SQLite Migrations)

No changes are made to the 4 SQLite tables (`items`, `item_bodies`, `access_requests`, `config`).

- **`ItemMetadata`** (`src/types.ts`, stored plaintext in `items.metadata_json` for `inbox` and sealed in `items.summary_json` for `vault`):
  ```ts
  export interface ItemMetadata {
    from: string;
    forwarded_from: string | null;
    forwarded_date?: string | null; // ISO-8601 UTC; absent/null on pre-feature rows
    subject: string;
    date: string;
    attachments: AttachmentMetadata[];
  }
  ```
- **`ItemContent`** (`src/types.ts`, stored sealed in `item_bodies.body_json`):
  - Gains optional `forwarded_date?: string | null` populated once at ingest (immutable at rest; overlaid at read time from `metadata_json` / `summary_json` so all read paths agree after manual overrides).
- **Backwards compatibility:** pre-existing rows without `forwarded_date` continue to parse cleanly. The UI computes the displayed **original date** from `summary.forwarded_date ?? null`; when missing, it displays `summary.date` (or `created_at` UTC date) with a subtle `*` marker and tooltip `"Original date not parsed; showing ingestion date"`.
- **MCP contract (`inbox_list`, `inbox_read`, `vault_request`/`vault_result`):**
  - `inbox_list` returns `metadata` including `forwarded_date` when present.
  - `inbox_list` `since`/`until` filter directly on effective original date (`forwarded_date ?? created_at`, using `Date.parse(forwarded_date)` when finite and falling back to `created_at`).
  - `inbox_read` overlays `items.metadata_json.forwarded_date` onto `content.forwarded_date` when present.
  - Vault `submitDecision` decrypts `items.summary_json` using the already-submitted `Item Key` and overlays `summary.forwarded_date` onto released item `content.forwarded_date` when present (leaving `item_bodies` and `headers.date` untouched).

### 4.2 Forwarded-Header Extraction (`src/ingest/forward.ts`)

Harden `extractForwardedFrom` and add `extractForwardedDate(text, html, referenceCreatedAtMs): string | null`:
- **Forward markers (`FORWARD_MARKER_RE`):** recognize multilingual US/EU forward markers (case-insensitive: EN, DE, FR, ES, IT, NL, PL, CS, SK — e.g. `Forwarded message`, `Original message`, `Weitergeleitete Nachricht`, `Message transféré`, `Mensaje reenviado`, `Messaggio inoltrato`, `Doorgestuurd bericht`, `Przekazywana wiadomość`, `Přeposlaná zpráva`, etc.).
- **Bounded scan:** top `2048` chars of `text`, else tag-stripped prefix of first `64 KB` raw `html` (max `2048` stripped chars), scanning a **`1024`-char window** immediately after the marker (increased from `512` chars so long `From:`/`To:`/`Subject:` blocks don't push `Date:`/`Sent:` out of range).
- **Header labels recognized** (line-anchored, linear regexes without catastrophic backtracking):
  - `extractForwardedFrom`: localized `From:` labels across EN/DE/FR/ES/IT/NL/PL/CS/SK (`From`, `Von`, `De`, `Da`, `Van`, `Od`, `Odesílatel`)
  - `extractForwardedDate`: localized `Date:`/`Sent:` labels across EN/DE/FR/ES/IT/NL/PL/CS/SK
- **Whitespace normalization:** replace `[\u00a0\u202f]` (non-breaking and Gmail ICU narrow no-break space before `AM`/`PM`) with ASCII space, and strip control characters before parsing. Cap candidate line length at `128` chars.
- **Supported date formats** (zero extra runtime dependencies):
  1. **RFC 2822 / ISO-8601 / space-separated ISO:** e.g. `Mon, 18 Nov 2024 09:41:00 +0100`, `2024-11-18T09:41:00Z`, `2024-11-18 09:41:00`, `2024-11-18`.
  2. **US / English month-first & day-first (with EU & US/Canada TZ offsets):** e.g. `On Monday, November 18th, 2024 at 09:41`, `Mon, Nov 18, 2024 at 9:41 AM EST`, `18 Nov 2024 at 09:41 CET`, `18 November 2024, 09:41` (strip weekday, ordinal suffix `st|nd|rd|th`, and connector).
  3. **European numeric day-first & localized month names (EN/DE/FR/ES/IT/NL/PL/CS/SK):** `DD.MM.YYYY` or `DD. MM. YYYY` with optional `HH:MM`, and localized month names (diacritic-folded lookup, normalized to `YYYY-MM-DDTHH:MM:00.000Z` or `T00:00:00.000Z` when day-only, with EU/US timezone offset applied when present).
  4. **Explicitly reject ambiguous `MM/DD/YYYY` slash dates:** return `null` rather than guessing month vs. day.
- **Sanity bounds & fail-safe:**
  - Validate calendar date exists (reject e.g. `31.02.2024`).
  - Require year `>= 1990` and timestamp `<= referenceCreatedAtMs + 48 * 3_600_000` (48 h timezone/clock-skew allowance).
  - Never reject email ingest on unparseable, ambiguous, or out-of-range dates — return `null`.
- Export a reusable linear `stripHtmlToText(html, maxChars)` helper so `GET /api/items/:id/inbox-body` shares the exact same non-backtracking HTML stripper for HTML-only previews.

### 4.3 `BlobStore` Extension (`src/blobs.ts`)

Add `deleteMany(keys: string[]): Promise<void>` to `BlobStore`:
- `R2BlobStore.deleteMany(keys)`: no-op if `keys.length === 0`, otherwise calls `await this.bucket.delete(keys)` in chunks of at most `1,000` keys (Cloudflare R2 deletes up to 1,000 keys in a **single** subrequest).
- Single-item `DELETE /api/items/:id` and `POST /api/items/bulk-delete` both use `deleteMany` when `attachmentCount > 0`.

### 4.4 HTTP API Contracts

All endpoints below require `Authorization: Bearer <sessionToken>` (Approver session from `/api/auth/verify`), emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, enforce the existing `64 KB` stream-read JSON body limit (`413` above), and on mutating verbs (`PATCH`, `PUT`, `POST`, `DELETE`) enforce `Origin` matching `PUBLIC_BASE_URL` and `Content-Type: application/json` (for JSON-body endpoints).

**Route matching order (critical):** match exact paths `/api/items/bulk-tags` and `/api/items/bulk-delete` **before** matching `/api/items/:id` (`PATCH`/`DELETE`). On `/api/items/:id`, return `405` with `Allow: PATCH, DELETE` for unsupported methods.

#### `GET /api/items?collection=&tag=&before=&limit=` (enhanced, backwards compatible)
- Existing fields (`agentsEnabled`, `items`, `next_before`) remain unchanged.
- Adds `tagsSummary`: `{ inbox: { total, tags: Record<string, number> }, vault: { total, tags: Record<string, number> } }` (computed by reusing `tagsList()` logic, so tag chips with counts render immediately on unlock with no extra round trip).

#### `GET /api/items/:id/inbox-body` (new)
- **Scope:** strictly `collection = 'inbox'`. Returns `404` for missing IDs **and** for `vault` IDs (mirrors how `GET /api/items/:id/body` returns `404` for `inbox` IDs).
- **Behavior:** reads `items.metadata_json` + `item_bodies.body_json`, decrypts via `openInboxBody(INBOX_KEY, id, envelope)`, overlays `metadata.forwarded_date` onto `forwarded_date`, and computes preview text:
  - If `content.text` has `>= 200` trimmed chars (or `content.html` is empty), return `text: content.text`, `text_source: "plain"`.
  - Else (empty/stub `text` and non-empty `html`), return `text: stripHtmlToText(content.html, 65_536)` (capped at `64 KB`), `text_source: "html_stripped"`.
- **Response:**
  ```json
  {
    "id": "...",
    "collection": "inbox",
    "headers": { "from": "...", "to": "...", "subject": "...", "date": "...", "message_id": "..." },
    "forwarded_from": "...",
    "forwarded_date": "2024-11-18T09:41:00.000Z",
    "text": "...",
    "text_source": "plain",
    "has_html": true,
    "attachments": [{ "index": 0, "filename": "...", "content_type": "...", "size": 1234 }]
  }
  ```
- Raw `html` is omitted from the preview payload (prevents accidental unsafe rendering; UI displays `text` only via `textContent`).

#### `PATCH /api/items/:id` (new)
Updates tags and/or original date override without touching `item_bodies`.
- **Shared validation:** `tags` (when present) must be an array of `0..5` strings, each normalized lowercase and matching `^[a-z0-9-]{1,32}$`; duplicates removed. Reject unknown top-level fields and empty no-op updates (`400`).
- **For `inbox` items:** accepts `{ tags?: string[], forwarded_date?: string | null }`.
  - `forwarded_date` (when string) is validated strictly by reusing `parseStrictIso8601` (from `src/mcp.ts`, extracted to a shared helper), requiring year `>= 1990` and `<= Date.now() + 48h`, and stored in canonical UTC `.toISOString()`.
  - Reject `summary` field on `inbox` items (`400`).
- **For `vault` items:** accepts `{ tags?: string[], summary?: { iv: string, ct: string } }`.
  - Reject plaintext `forwarded_date` field on `vault` items (`400`) — enforces zero-knowledge invariant.
  - When `summary` is present:
    - Reject unknown keys inside `summary` (only `iv` and `ct` allowed).
    - Require canonical base64url strings via `fromBase64Url`.
    - Require `iv` decodes to exactly `12` bytes AND **`summary.iv !== existing.summary.iv`** (prevents AES-GCM nonce reuse under the same `Item Key`).
    - Require `ct` decodes to `16..32768` bytes (`32 KB` ceiling accommodates worst-case `50` attachments × `255`-char filenames + `500`-char subject + `500`-char `forwarded_from` + `16`-byte GCM tag while fitting comfortably inside the 64 KB HTTP body limit).
  - Server preserves the existing `wrappedKey` verbatim and stores `{ v: 1, alg: "RSA-OAEP-256+A256GCM", wrappedKey: existing.wrappedKey, summary: newSummary }`.
- **Client-side vault re-seal flow (before calling `PATCH`):**
  1. Unwrap item's `Item Key` from `wrappedKey` using the in-RAM RSA private key.
  2. Decrypt current `summary` payload, verify expected fields, update `forwarded_date`.
  3. Generate a fresh 12-byte random IV (verifying `newIvB64Url !== oldIvB64Url`) and AES-256-GCM encrypt with AAD `v=1|alg=RSA-OAEP-256+A256GCM|id=<itemId>|collection=vault|part=summary`.
  4. **Round-trip decrypt-verify** the newly sealed `{ iv, ct }` locally with the same `Item Key` and AAD before sending `PATCH`.
  5. Zero `itemKeyRaw.fill(0)` in `finally`.
- **Response:** `200 { ok: true, id, tags, metadata? , wrappedKey?, summary?, tagsSummary }`.
- **Audit log:** `items.update` (with `itemId`, `collection`, `tagCount`, `status`; never tag names, dates, or ciphertext).

#### `POST /api/items/bulk-tags` (new)
- **Request:** `{ ids: string[1..100], add?: string[], remove?: string[] }`.
- **Validation:**
  - Enforce `ids.length >= 1 && ids.length <= 100` **before** deduping (reject empty/invalid ID strings).
  - Reject `add.length > 5` (`LIMITS.MAX_TAGS`).
  - Normalize/lowercase/dedupe `add` and `remove` against `^[a-z0-9-]{1,32}$`; require at least one of `add` or `remove` non-empty.
  - Reject overlap between `add` and `remove` (`400`).
- **Behavior:** single atomic DO SQLite transaction. For each existing deduped ID: remove matching tags first, then append `add` tags not already present.
  - If the resulting tag set would exceed `LIMITS.MAX_TAGS` (`5`), leave that item unchanged and record its ID in `skippedMaxTagsIds`.
  - If the tag set did not change, record its ID in `unchangedIds`.
  - Otherwise persist and record its ID in `updatedIds`.
- **Response:** `200 { updatedIds: string[], unchangedIds: string[], skippedMaxTagsIds: string[], missingIds: string[], tagsSummary }`.
- **Audit log:** `items.bulk_tags` (`itemCount`, `updatedCount`, `skippedCount`, `status`).

#### `DELETE /api/items/:id` (enhanced)
- Uses `BlobStore.deleteMany` for attachment keys when `attachmentCount > 0`.
- Continues to purge any live RAM `downloadTokens` / `releases` referencing `id` (from Phase 2/3 hardening).
- Adds fresh `tagsSummary` to the `200` response (`{ ok: true, id, tagsSummary }`).

#### `POST /api/items/bulk-delete` (new)
- **Request:** `{ ids: string[1..25] }` (enforce length `1..25` before deduping; dedupe IDs).
- **Subrequest-safe execution:**
  1. Fetch delete info for all requested IDs in **1 batched DO RPC** (`getItemsDeleteInfo(ids)`). Record unknown IDs in `missingIds`.
  2. Maintain `let blobsDeleted = 0; const MAX_BLOBS_PER_CALL = 200;`. For each existing item sequentially:
     - If `blobsDeleted > 0 && blobsDeleted + info.attachmentCount > MAX_BLOBS_PER_CALL`, push `info.id` (and remaining items) into `deferredIds` and stop (ensuring a single item with 50 attachments still makes progress when `blobsDeleted === 0`).
     - Delete all keys `0..info.attachmentCount - 1` via `blobStore.deleteMany(keys)` (1 R2 subrequest per item).
     - On blob error, leave SQLite rows intact and add `info.id` to `failedIds`.
     - Otherwise call `doStub.deleteItem(info.id)` (which atomically deletes `item_bodies` + `items` and purges live RAM `downloadTokens` / `releases`), increment `blobsDeleted += info.attachmentCount`, and push `info.id` to `deletedIds`.
  3. UI automatically loops on `deferredIds` with progress feedback until `deferredIds.length === 0`.
- **Response:** `200 { deletedIds: string[], failedIds: string[], missingIds: string[], deferredIds: string[], tagsSummary }`.
- **Audit log:** `items.bulk_delete` (`deletedCount`, `failedCount`, `attachmentCount`, `blobMs`, `status`). Triggers throttled `NOTIFY_ON_ERRORS` alert if `failedIds.length > 0`.

### 4.5 Web UI Specification (`/items` — Option A: Raycast Split Inspector)

All HTML/CSS/JS stays in `src/assets/{styles,crypto-js,items-js}.ts`, served directly by the Worker with strict CSP (`style-src 'self'`, zero external fonts/CDNs) and `no-store`. DOM nodes are built with `document.createElement` + `textContent` only (zero `innerHTML`, zero `DOMParser`).

- **Visual system & CSS tokens (`src/assets/styles.ts`):**
  - **Dark mode (default):** layered Raycast obsidian (`#08090c` outer / `#111318` shell / `#0e1015` pane / `#191c23` elevated controls), hairline `1px` specular borders (`rgba(255,255,255,0.08)`), signature coral accent (`#ff6363`) for active command focus and primary CTAs, and amber (`#f59e0b`) reserved exclusively for the `3px` `vault` rail + `🔒` + untrusted warnings.
  - **Light mode (`prefers-color-scheme: light`):** matching crisp neutral surfaces (`#eceef2` outer / `#ffffff` shell / `#f8f9fb` pane / `#f1f3f7` elevated controls) with accessible contrast across every badge, button, and input.
  - **Cross-page consistency:** apply the same token system, hairline controls, and bottom action bar styling to `/approve/:id` (preserving `#hidden-selected-badge`), `/setup`, and the Unlock shell.
- **Top Command Bar:**
  - Prominent `/` search input (`placeholder="Search subject, sender, #tag, or filename…"` with `<kbd>/</kbd>` hint), filtering loaded items client-side by `subject`, `forwarded_from`, `from`, tags, and attachment filenames.
  - Inline `All | Inbox | Vault` segmented control, `All yrs` year dropdown (derived from UTC `.slice(0, 4)` of effective original date), `Orig ↓` / `Ing ↓` sort toggle, `Load all (N)` button (loops `/api/items?limit=200&before=...` until `next_before === null`, unwrapping `vault` summaries in chunks of `12` with `setTimeout(0)` yields, accessible progress bar `N / M vault summaries decrypted`, `Cancel`, and graceful `401` re-unlock preserving loaded items), and **Lock** button.
  - Every control shares one uniform height (`28px` command bar controls / `34px` modal inputs) so nothing wraps crookedly or misaligns.
- **Tag-Facet Strip:**
  - Slim horizontally scrollable strip beneath the command bar (`All` + `#tag` chips with right-aligned tabular counts from `tagsSummary`), refreshed with fresh `tagsSummary` returned by every mutation (`PATCH`, `bulk-tags`, `DELETE`, `bulk-delete`).
  - **Hybrid behavior:** while `!allLoaded`, clicking a tag chip or collection segment fetches `GET /api/items?collection=...&tag=...&limit=200` from the server; once `allLoaded === true`, switching chips or collections filters instantly in memory.
  - **Prototype-pollution safety:** store tag count maps and lookups in `Map` or `Object.create(null)` so tag names like `constructor` or `prototype` never collide with object properties.
- **Desktop (`> 860px`) 54% / 46% Master-Detail Split:**
  - **Left pane (54%):** dense `34px` single-line rows (`[Checkbox] | UTC Date (tabular mono, amber * if unparsed) | 🔒 Subject | up to 2 tags + +N`), rounded active-row selection highlight, `3px` amber left rail (`box-shadow: inset 3px 0 0 0 var(--warn)`) for `vault` rows, and quiet default styling for `inbox` rows.
  - **Right Inspector pane (46%):** sticky detail view updating immediately on click or `j`/`k` navigation — zero layout jump. Displays explicit `🔒 Vault (ZK)` or `Inbox` badge, original + ingested UTC timestamps, full subject & sender, all tags, attachment chips (`filename · size`), direct `Edit` and two-step inline `Delete` actions, and decrypted plain-text body preview (`white-space: pre-wrap` via `textContent`).
  - **Debounced fetch & HTML-only fallback:** body fetches are debounced (~`150 ms`) with `AbortController` so rapid `j`/`k` scrolling does not flood `/inbox-body` or `/body`. For `inbox`, renders `GET /api/items/:id/inbox-body` (with server-provided `html_stripped` `64 KB` fallback tagged `"Preview extracted from HTML"`). For `vault`, fetches `GET /api/items/:id/body`, unwraps `Item Key` on demand, decrypts locally, zeroes `keyRaw.fill(0)` in `finally`, caches plain-text preview in closure RAM (cleared on Lock / `pagehide`), and uses a tiny DOM-free client-side tag-stripper in `crypto-js.ts` (no `DOMParser` / `innerHTML`, dropping `<script>`/`<style>`/`<!--...-->`, decoding common entities, capped at `64 KB`) for HTML-only vault emails in both `/items` and `/approve`.
  - **UTC date rendering & fallback cue:** always format dates, year buckets, and `<input type="date">` values from the UTC ISO prefix (`.slice(0, 10)`), never `toLocaleDateString()`. Rows without `forwarded_date` display `summary.date` / `created_at` followed by an amber `*` (`title="Original date not parsed; showing ingestion date"`).
- **Mobile (`<= 860px`):**
  - Collapses cleanly to the dense single-column list; tapping a row opens a full-width Inspector view with a `← Back to list` button (never burying the inspector below the list).
- **Persistent Raycast Bottom Action Bar (`38px`):**
  - Left: clickable Kill Switch status dot (`Agents ON` / `Kill Switch ACTIVE`, unchanged semantics).
  - Center/Right when `selected.size > 0`: contextual bulk toolbar (`N selected`, tag input, `+ Add`, `− Rem` calling `POST /api/items/bulk-tags` and surfacing `skippedMaxTagsIds`/`unchangedIds`, two-step `Delete` calling `POST /api/items/bulk-delete` in chunks of `25` and looping any `deferredIds`, `Clear`).
  - Right when nothing is selected: crisp `<kbd>` shortcut hints (`j/k Move · X Select · E Edit · / Search · L Lock`).
- **Raycast Centered Quick-Edit Modal (`E`):**
  - Backdrop-blurred centered dialog showing item subject subtitle (read-only), comma-separated tags input (`max 5`), `<input type="date">` for UTC `forwarded_date` (notes original `created_at` UTC ingestion date), `Esc` cancel, and `Save changes ↵`.
  - **Dirty-tracking:** track `dateChanged` explicitly so saving a tag-only edit does **not** send `forwarded_date` (preventing truncation of `T09:41:00.000Z` to midnight and avoiding unnecessary `vault` `summary_json` re-seals).
  - On save: `PATCH /api/items/:id` (for `vault`, re-seals `summary_json` with fresh IV and round-trip decrypt-verifies before sending). Updates local row state and `tagsSummary` immediately on success.
- **Keyboard shortcuts:**
  - `j` / `ArrowDown`: next row · `k` / `ArrowUp`: previous row · `x`: toggle checkbox selection · `e`: open Quick-Edit modal · `/`: focus command search bar · `l`: Lock vault & wipe RAM · `Esc`: close modal / blur search / exit mobile inspector. All shortcuts except `Esc` are ignored while typing inside inputs, textareas, or selects.
- **Key & session hygiene:**
  - Store only the `wrappedKey` string per vault row — never cache 500 unwrapped `Item Key`s in RAM. Unwrap on demand for preview/edit and zero `keyRaw.fill(0)` in `finally`.
  - Wrap per-item summary decryption in `try/catch` (corrupted rows render with `[Decryption failed — summary corrupted]` and remain deletable).
  - On `401`, hide `#items-section` behind the unlock form (preventing shoulder-surfing) while preserving `loadedItems` and `selectedIds` in closure RAM so re-unlock resumes seamlessly.
  - On explicit **Lock** (`L` or button) or `pagehide`, clear decrypted DOM and drop JS references to `sessionToken`, `privateKey`, `loadedItems`, and cached preview strings.

### 4.6 Logging Allowlist Updates (`src/log.ts`)

- Add event names (documentation): `items.update`, `items.bulk_tags`, `items.bulk_delete`.
- Add numeric allowlisted fields: `failedCount`, `updatedCount`, `skippedCount`.
- Never log tag names, dates, subjects, senders, filenames, or ciphertext.

---

## 5. Security & Invariant Audit Matrix

| Hard Invariant | How this design satisfies it |
| :--- | :--- |
| **1. Deploy boundary** | Zero new secrets, zero new runtime deps, no Cron Trigger / prod config changes required. |
| **2. No plaintext bodies/keys at rest** | `vault` date overrides re-seal `summary_json` client-side with fresh IV (`!== existing`) and round-trip verify; server rejects plaintext `forwarded_date` on `vault` (`400`) and preserves `wrappedKey`. `inbox` bodies stay sealed in `item_bodies`. `/items` keeps only `wrappedKey` per row (never 500 raw Item Keys). |
| **3. Ingest fails closed** | `extractForwardedDate` runs *after* sender verification and MIME parse, never throws, never widens header trust, rejects ambiguous `MM/DD/YYYY`, and falls back to `null`. |
| **4. Vault release needs a human** | No new MCP tools expose vault items. `GET /api/items/:id/body` remains vault-only; `GET /api/items/:id/inbox-body` is inbox-only. Single and bulk delete purge matching live RAM `releases` and `downloadTokens`. |
| **5. Web UI hygiene** | Worker-served `src/assets/*.ts`, strict CSP, `no-store`, `textContent` only (zero `innerHTML`, zero `DOMParser`), `Origin` + `Content-Type: application/json` checks on all new `PATCH`/`POST` routes, 64 KB stream-read body cap, `Lock` + `pagehide` wipe. |
| **6. Untrusted content** | Previews render decrypted `text` (and stripped HTML-only fallback) via `textContent` only; raw `html` omitted from `/inbox-body`; tags validated against `^[a-z0-9-]{1,32}$` and stored in `Map`/`Object.create(null)`. |
| **7. Allowlist logging** | Only IDs, counts, timings, sizes, and status codes logged via `src/log.ts`. Tag names, dates, and subjects are never logged. |

---

## 6. Phased Implementation & Verification Plan

1. **Phase 4A — Forwarded dates, `BlobStore.deleteMany`, & triage/bulk/preview APIs**
   - Extract shared `parseStrictIso8601` helper; implement hardened `extractForwardedFrom` + `extractForwardedDate` + exported `stripHtmlToText` in `src/ingest/forward.ts` and wire into `src/email.ts`.
   - Add `deleteMany(keys)` to `BlobStore` / `R2BlobStore` (`src/blobs.ts`).
   - Update `src/types.ts`, `src/gate-do.ts` (`forwarded_date` overlay in `inboxRead`, `since`/`until` on `forwarded_date ?? created_at`, `submitDecision` overlaying `summary.forwarded_date`, `getItemsDeleteInfo`, `updateItem`, `bulkUpdateTags`), `src/web/routes.ts` (`GET /api/items` `tagsSummary`, `GET /api/items/:id/inbox-body`, `PATCH /api/items/:id`, `POST /api/items/bulk-tags`, `POST /api/items/bulk-delete`, `DELETE /api/items/:id` using `deleteMany` + returning `tagsSummary`, exact bulk route matching before `:id`), and `src/log.ts`.
   - **Verify:** unit/Miniflare tests covering RFC 2822, ISO/space-ISO, Proton English, Gmail `\u202f`, day-first English months, European `DD.MM.YYYY`, multilingual US/EU markers/headers/dates/timezones (EN, US `EST`/`PDT`, DE `MEZ`, FR `CET`, ES, IT, NL, PL, CS `SEČ`), ambiguous `MM/DD/YYYY` rejection, and invalid/future dates; `inbox_list` `since`/`until` matching `forwarded_date ?? created_at`; `inbox_read` + `/inbox-body` + vault `submitDecision` overlaying edited `forwarded_date`; `/inbox-body` HTML-only fallback (capped at `64 KB`); `GET /api/items/:id/body` still 404s on inbox and `/inbox-body` 404s on vault; `PATCH` vault rejects plaintext `forwarded_date`, rejects reused IV and `> 32768 B` ct and unknown keys, preserves `wrappedKey`; `bulk-tags` enforces pre-dedup 100-ID cap, `add.length <= 5`, overlap rejection, 5-tag cap, and `unchangedIds`; `bulk-delete` uses `deleteMany`, enforces `200`-blob cap with `deferredIds`, purges live RAM releases/tokens, and leaves SQLite intact on R2 failure; `Origin`/`Content-Type`/`401`/`405`/`413` checks on every new route.
2. **Phase 4B — Option A (Raycast Split Inspector) UI overhaul & real deploy**
   - Implement the Option A Raycast Split Inspector token system and layout across `src/assets/styles.ts`, `src/assets/crypto-js.ts` (client-side vault summary re-seal with round-trip verify + DOM-free `stripHtmlToText`), `src/assets/items-js.ts` (top command bar, 54/46 split with debounced `AbortController` live Inspector, bottom action bar, Quick-Edit modal, keyboard shortcuts `j`/`k`/`x`/`e`/`/`/`l`/`Esc`, mobile Back-button inspector), `src/assets/approve-js.ts` (shared theme + `stripHtmlToText`, preserving `#hidden-selected-badge`), and `src/web/routes.ts` (`ITEMS_PAGE_BODY`, plus consistent styling on `/approve/:id`, `/setup`, and Unlock).
   - **Verify:** CSP/`no-store`/zero-`innerHTML`/zero-`DOMParser` tests on `/items`, `/approve`, `/setup`, and `/assets/*`; keyboard-shortcut & mobile Back-button inspector verification; manual local preview (`wrangler dev` + `scripts/dev-send-email.mjs`); update `docs/ARCHITECTURE.md` and `docs/MVP_PLAN.md`; deploy from Operator Machine after diff review; live-verify with real forwarded receipts/invoices on both desktop and mobile browsers (light & dark mode).

---

## 7. Resolved Review Decisions

All open design questions were resolved on 2026-12-25:

1. **Automated `inbox` retention:** postponed out of Phase 4 (Cron Trigger, retention config/endpoints/modal/sweep cut to keep Phase 4 lean).
2. **`forwarded_date` authority across read paths:** keep `item_bodies` immutable; overlay `items.metadata_json.forwarded_date` on `inbox_read` & `/inbox-body`, and decrypt `items.summary_json` in vault `submitDecision` to overlay `forwarded_date` onto released vault items.
3. **`inbox_list` `since`/`until` semantics:** no prod data exists yet, so switch `since`/`until` directly to effective original date (`forwarded_date ?? created_at`) instead of adding duplicate `sent_since`/`sent_until` params.
4. **HTML-only email previews:** server-side tag-stripped plain-text fallback (`64 KB` cap) for `inbox`, plus DOM-free client-side tag-stripper for HTML-only `vault` previews (`/items` and `/approve`), always rendered via `textContent`.
5. **Bulk-delete subrequest budget:** add `BlobStore.deleteMany(keys)` (`R2Bucket.delete(keys)` — 1 subrequest/item) plus a `200`-blob safety cap returning `deferredIds`.
6. **Tag chips & collection filtering before "Load all":** hybrid — server-fetch `GET /api/items?collection=...&tag=...&limit=200` while `!allLoaded`; instant in-memory filtering once `allLoaded === true`.
7. **Vault `summary_json` re-seal validation:** raise `ct` max to `32768` bytes, reject `summary.iv === existing.summary.iv`, reject unknown keys, and round-trip decrypt-verify client-side before sending `PATCH`.
8. **Concurrent edits:** last-write-wins is sufficient for a single-owner tool now that the retention sweep race is removed.
9. **Phase 4B visual & interaction design:** selected **Option A: Raycast Split Inspector** (54/46 master-detail split, obsidian `#111318` + coral `#ff6363` palette with light mode and amber `#f59e0b` reserved for vault rail + `🔒` + untrusted warnings, top command bar, slim tag-facet strip, persistent bottom action bar, centered Quick-Edit modal, keyboard shortcuts `j`/`k`/`x`/`e`/`/`/`l`/`Esc`, and mobile Back-button inspector), applied consistently across `/items`, `/approve/:id`, `/setup`, and Unlock.
