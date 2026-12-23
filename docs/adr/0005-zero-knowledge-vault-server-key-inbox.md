# Zero-knowledge vault, server-keyed inbox

Vault bodies and summaries are sealed to an RSA public key whose private key exists, unwrapped, only in the Approver's browser (wrapped by a passphrase-derived key). Inbox bodies are encrypted with a symmetric `INBOX_KEY` held as a Worker secret.

**Why vault stays zero-knowledge:** Cloudflare already sees forwarded mail as it arrives and serves the JS, so zero-knowledge doesn't protect against Cloudflare *actively*. Its real value is twofold: (1) **unreleased vault items survive a passive storage, backup, or 30-day DO point-in-time-recovery leak**, because no key capable of decrypting them is stored at rest; and (2) it lays the exact cryptographic foundation for **post-MVP browser-encrypted document uploads** (medical, finance, tax PDFs), where Cloudflare never sees plaintext even on ingest. With item picking done in the browser ([0006](./0006-human-picks-vault-items.md)) and approvals submitting Item Keys ([0007](./0007-approval-submits-item-keys.md)), keeping it costs little.

**Why inbox uses a server key:** agents must read inbox items with no human online, so the server must be able to decrypt them. Encrypting anyway (instead of storing plaintext) keeps bodies and blobs out of storage dumps and recovery history for ~10 lines of code.

## Considered Options

| Option | Verdict |
|---|---|
| **Browser-held RSA-OAEP Vault Key + server-held `INBOX_KEY`** | ✅ Protects vault at rest from passive leaks/PITR and unlocks true zero-knowledge browser uploads post-MVP, while keeping inbox frictionless |
| Server-held vault key + one-tap Telegram approve ("Architecture 2") | Smoother phone approvals, but every stored vault item becomes readable by anyone with storage + secrets access. ❌ For vault; ✅ effectively adopted for `inbox` |
| Server-held vault key + Passkey / Cloudflare Access auth | Cuts ~40% of browser crypto and `/setup` complexity if the project were *only* forwarded email forever, but gives up zero-knowledge at rest and blocks true zero-knowledge document uploads. ❌ |
| Plaintext inbox | ❌ AES-GCM encryption is nearly free, and bookings/receipts still contain personal data |

## Consequences

- Every mobile unlock runs 600k-iteration PBKDF2 plus up to 200 RSA-OAEP-2048 decrypts (~0.6–1.6 s on a modern phone), and vault search is strictly client-side over paginated batches.
- Workers runtime caps PBKDF2 at 100k iterations, so 600k-iteration KDF tests run in a separate Node test suite.
- A lost passphrase makes vault items unrecoverable by design (acceptable because originals remain in Proton Mail / Proton Drive).
- **Revisit:** if browser-encrypted document uploads were ever dropped permanently, a server-keyed vault behind WebAuthn/Cloudflare Access would be measurably simpler.
