# Architecture Decision Records

Each ADR captures one architectural trade-off: the context, what was decided, why, which alternatives were rejected, and the resulting consequences. Exact system behaviour is specified in [ARCHITECTURE.md](../ARCHITECTURE.md).

## Platform & Runtime

| # | Decision |
|---|---|
| [0001](./0001-cloudflare-workers-single-durable-object.md) | Cloudflare Workers + one SQLite Durable Object |
| [0002](./0002-workers-paid-parse-at-ingest.md) | Workers Paid; parse MIME at ingest |
| [0011](./0011-platform-retention-and-logging-limits.md) | Accept point-in-time recovery; disable invocation logs |
| [0013](./0013-r2-sealed-attachments-and-capability-urls.md) | Sealed attachments in Cloudflare R2 (via `BlobStore`) and single-use capability URLs |

## Ingest, Security & Trust Boundaries

| # | Decision |
|---|---|
| [0003](./0003-sender-verification-by-header-position.md) | Sender verification by Cloudflare header position (`+ To` & `Message-ID` anti-replay) |
| [0005](./0005-zero-knowledge-vault-server-key-inbox.md) | Zero-knowledge vault, server-keyed inbox |
| [0007](./0007-approval-submits-item-keys.md) | Approval submits Item Keys, not plaintext |
| [0010](./0010-approval-is-disclosure.md) | Approval is a disclosure decision (lethal trifecta reframed) |
| [0012](./0012-deploy-boundary-and-supply-chain.md) | Deploy Boundary + supply-chain controls |

## Data Model, UX & Protocol

| # | Decision |
|---|---|
| [0004](./0004-collections-and-tags.md) | Two collections (`inbox`, `vault`) plus subaddress tags |
| [0006](./0006-human-picks-vault-items.md) | The Approver picks vault items; agents see tags/counts only |
| [0008](./0008-minimal-telegram-notifications.md) | Minimal Telegram notifications |
| [0009](./0009-long-poll-over-mcp-tasks.md) | Long-poll + `next_action` + 30 s grace instead of MCP Tasks |

## Empirical Evidence

- [Email-auth spike](../../spikes/email-auth/README.md): live Cloudflare Email Routing header layout, spoof tests, `+` routing, and CPU measurements.

## Removed from the first spec (dead ends)

The initial spec grew through repeated hardening passes. Subsequent design and security reviews deliberately cut these items to preserve KISS and eliminate false security guarantees:

| Removed | Why |
|---|---|
| "Tier 1 / Tier 2" trust tiers keyed by plugin type | Replaced by collections keyed by data sensitivity ([0004](./0004-collections-and-tags.md)) |
| `vault_list_items` + plaintext vault metadata + `NOTIFY_ON_LIST` audit pings | Subjects leaked to agents and were an unapproved injection channel ([0006](./0006-human-picks-vault-items.md)) |
| Browser submits decrypted plaintext (5 MB submit body) | Anyone with a session could forge content ([0007](./0007-approval-submits-item-keys.md)) |
| Subjects and reasons in Telegram, plus URL defanging logic | Leaked metadata to Telegram; defanging becomes unnecessary ([0008](./0008-minimal-telegram-notifications.md)) |
| Streaming only the first 64 KB of headers to save CPU | Not a CPU win (parsing dominates), but kept for memory safety against 25 MiB unauthenticated spoofs ([0002](./0002-workers-paid-parse-at-ingest.md)) |
| "Seal raw, parse MIME in browser" (Free-plan comeback) | Running an untrusted MIME parser in the zero-knowledge browser holding the Vault Private Key is a security regression ([0002](./0002-workers-paid-parse-at-ingest.md)) |
| Hard server-side tag enforcement on approve | Added server code while blocking the owner from approving an item filed under a different tag ([0006](./0006-human-picks-vault-items.md)) |
| Backblaze B2 + hand-rolled SigV4 in MVP | Replaced with native Cloudflare R2 behind a thin `BlobStore` interface; B2/S3 remains a configurable post-MVP adapter ([0013](./0013-r2-sealed-attachments-and-capability-urls.md)) |
| Persistent `wrangler login` on Operator Machine & Agent-Host-synced `wrangler.prod.toml` | Incompatible with running MCP agents on the Operator Machine and exposed prod routing to Agent Host tampering ([0012](./0012-deploy-boundary-and-supply-chain.md)) |
| Free-plan contortions (5 MB caps, CPU benchmarks, Error 1102 breadcrumbs) | The spike measured 21 ms for a normal newsletter; Paid removes the whole class ([0002](./0002-workers-paid-parse-at-ingest.md)) |
| HTML→text heuristics, `.eml` unwrapping, forward-prefix stripping, PGP / inline-image filters | Polish; agents read HTML. Back in the backlog if needed |
| "Zero plaintext logs" promised by our logger alone | Platform invocation logs bypass it ([0011](./0011-platform-retention-and-logging-limits.md)) |
| "Lethal trifecta closed by never pre-approving `send_email`" | Agents already have internet access ([0010](./0010-approval-is-disclosure.md)) |
| Per-agent collection scopes | The owner decided all agents may access all collections; tags scope each approval instead |
| Generalised `pending_requests(tool_name, request_json)` for future plugins | YAGNI; `access_requests` is vault-only until a second gated tool exists |
| Secret recipient address as an extra sender check | Static obscurity, not authentication ([0003](./0003-sender-verification-by-header-position.md)) |
| "Architecture 2" (one-tap Telegram approval with a server-held vault key) as an escape hatch | Kept only as the inbox model; the vault stays zero-knowledge ([0005](./0005-zero-knowledge-vault-server-key-inbox.md)) |
