# Approval submits Item Keys, not plaintext

On approval the browser submits `{ id, itemKey }` per selected item, where `itemKey` is the item's 32-byte AES key that it decrypted with the vault private key. `GateDO` fetches each body from `item_bodies` and decrypts it itself, and the AES-GCM tag proves the content is authentic.

**Why:** the first spec had the browser submit decrypted plaintext, so the server released whatever it was sent. Anyone holding a valid session token could therefore **forge content** delivered to an agent. Getting one only requires replaying `authKey`, which is a static, password-equivalent value visible wherever TLS terminates. An Item Key can only come from someone who holds the vault private key, and it can't produce anything but the genuine content. As a bonus the submit body shrinks from multi-MB to about 1 KB.

## Considered Options

| Option | Verdict |
|---|---|
| **Browser submits `{ id, itemKey }` (32 bytes/item)** | ✅ AES-GCM tag proves authenticity; ~1 KB submit payload; `GateDO` holds only 32-byte keys for on-demand attachment decryption |
| Browser submits decrypted plaintext (first spec) | ❌ Any holder of a valid session token could forge arbitrary content delivered to an agent, and submit bodies grew up to multi-MB |
| Re-encrypt to an ephemeral agent public key (browser → agent E2E) | Would hide released content from Cloudflare transiently, but requires every MCP client to manage asymmetric keys and decrypt responses itself. ❌ Overkill for standard MCP clients |

## Consequences

- The server learns the Item Keys of approved items only; it would see their plaintext during release anyway. Item Keys live in RAM only and are never persisted.
- The approve page displays subject and sender from the decrypted summary, never from server-supplied plaintext. AAD binds each summary, body, and attachment blob to its item ID and index.
