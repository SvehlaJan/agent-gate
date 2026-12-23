# Accept point-in-time recovery; disable invocation logs

Two platform behaviours limit what agent-gate can promise.

1. **Point-in-time recovery:** SQLite-backed Durable Objects keep 30 days of history that the account holder can restore. "Deleted" rows (inbox metadata, tags, request reasons, ciphertext) remain recoverable for 30 days. **Accepted**: bodies are sealed anyway, and the docs say "deleted" rather than "wiped". **Rule:** never write Item Keys or plaintext to SQLite, even briefly.
2. **Invocation logs:** with Workers observability enabled, Cloudflare records per-request metadata (URL, status, client connection data) itself, bypassing the allowlist logger. **Decided:** set `[observability.logs] invocation_logs = false` and keep only our own allowlisted logs. Invariant wording: "our code never logs X", not "nothing is ever logged".

**Why it matters:** the first spec promised "wiped immediately" and "logs contain no raw IPs". Neither holds by default on this platform.

## Considered Options

| Option | Verdict |
|---|---|
| **Accept 30-day DO PITR (ciphertext only) + disable `invocation_logs`** | ✅ Honest, zero extra infrastructure; keeps single-DO simplicity while ensuring logs stay strictly allowlisted |
| Move state to KV / external Postgres to avoid DO PITR | ❌ Loses single-writer transactional SQLite + in-RAM long-poll waiters in one object, or adds a separate database host to operate |
| Keep Workers `invocation_logs = true` and rely on `src/log.ts` alone | ❌ Platform logs record raw URLs and connection metadata outside our allowlist |

## Consequences

- All documentation says "deleted" (never "cryptographically wiped") for SQLite metadata rows, and strictly forbids ever persisting Item Keys, download tokens, or plaintext bodies to SQLite.
- Cloudflare R2 objects have no hidden versions or DO PITR on delete; deleting an item deletes its R2 blobs first, then its SQLite rows.
- Debugging relies on `traceId`-correlated allowlisted logs from `src/log.ts` rather than platform request logs.
