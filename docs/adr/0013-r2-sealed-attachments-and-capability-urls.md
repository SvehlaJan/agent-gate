# Sealed attachments in Cloudflare R2 (via `BlobStore`) and single-use capability URLs

All kept email attachments (PDFs, `.ics` calendar invites, `.eml` forwards, standalone images; dropping `< 50 KB` `cid:` inline signature images) are AES-256-GCM sealed at ingest and stored behind a thin, backend-agnostic `BlobStore` interface (`src/blobs.ts`: `put`, `get`, `delete`) using opaque S3-compatible keys (`<collection>/<itemId>/<index>`). MVP ships `R2BlobStore` backed by a native Cloudflare R2 binding (`env.BLOBS`, EU jurisdiction). Text attachments (`≤ 128 KB` each, `≤ 512 KB` total per response) are fetched and decrypted transparently in the stateless Worker and returned inline; binary attachments, larger text attachments, and inline overflow are delivered via strictly single-use, 3-minute capability download URLs (`GET /d/:token`).

**Why:** the project's flagship use cases — invoices (`vault+tax+invoice@`), eshop receipts, bookings and calendar invites (`inbox@`) — put their actual data inside PDF and `.ics` attachments. Delivering binary PDFs inline as base64 in MCP JSON-RPC responses explodes CLI harness token budgets (Claude Code caps MCP tool outputs at ~25k tokens / ~100 KB, which a single 100 KB PDF exceeds). At personal scale (< 5 GB expected over several years), Cloudflare R2 gives 10 GB/mo free storage, 1M writes / 10M reads free, \$0 egress, EU data residency (`eu` jurisdiction), no hidden object versions on delete, native Miniflare local emulation, zero storage credentials to manage, and zero SigV4 signing code — while preserving the exact same zero-knowledge guarantee for vault blobs (which are encrypted under browser-wrapped per-item `Item Key`s) and keeping CSP strictly `connect-src 'self'` for future browser-encrypted document uploads (streaming `request.body` straight into `env.BLOBS.put`). Keeping storage behind `BlobStore` preserves a clean seam to plug in a configurable Backblaze B2 / S3 adapter later if storage ever outgrows 10 GB or multi-cloud separation is desired.

## Considered Options

| Option | Verdict |
|---|---|
| **Cloudflare R2 (`BLOBS` binding) behind `BlobStore` + single-use `/d/:token`** | ✅ 10 GB free, \$0 egress, EU residency, 0 storage secrets, 0 SigV4 code, native Miniflare emulation, keeps `connect-src 'self'` for future uploads, swappable to B2/S3 later; keeps `GateDO` RAM tiny (only 32-byte `itemKey`s held in RAM) |
| Backblaze B2 (S3 API + hand-rolled SigV4) in MVP | Viable (and cheaper past 10 GB: \$6.95/TB vs. \$18.50/TB), but adds ~70+ lines of SigV4 signing, 2 secrets, 2 vars, pod-`503` retry logic, a local S3 mock server, and CORS/CSP friction for future browser uploads — without improving vault zero-knowledge or Cloudflare-account-takeover security (since B2 keys would also live in Worker secrets). Deferred as an optional `BlobStore` adapter |
| Drop attachments in MVP | ❌ Breaks flagship invoice PDF and `.ics` calendar-invite workflows |
| Store attachments as SQLite BLOBs in `GateDO` | Couples multi-MB blobs to DO SQLite storage/30-day PITR and would require migrating to object storage soon anyway for uploaded documents |
| Inline base64 `EmbeddedResource` MCP blobs | ❌ Blows CLI harness token caps on normal PDFs. Kept in backlog (`attachment_read`, capped) for non-shell clients like Claude Desktop |
| Server-side PDF text extraction in the Worker | ❌ Adds heavy npm dependencies and fails on scanned/image-based medical and tax PDFs |
| Reusable 3-minute download URLs | ❌ A leaked URL in shell history or transcripts remains usable even after the agent downloaded the file |

## Consequences

- `items` stores `attachment_count` so `DELETE /api/items/:id` deterministically deletes blobs `0 .. N-1` via `BlobStore.delete` *before* atomically deleting `item_bodies` + `items` without decrypting vault envelopes or storing plaintext filenames.
- Sealed Item Content records backend-agnostic `blob_key` (`<collection>/<itemId>/<index>`) and `iv` so migrating or configuring another `BlobStore` adapter (e.g. Backblaze B2) later requires no schema change.
- R2 bucket jurisdiction (`eu`) must be selected at creation time; it cannot be changed later.
- Coding agents need shell access (`curl`) to fetch binary attachments; non-shell MCP clients (Claude Desktop) wait for the post-MVP `attachment_read` backlog tool.
- Browser-side PDF preview on `/approve/:id` stays in the post-MVP backlog (filename, MIME type, size and email text preview suffice for MVP).
