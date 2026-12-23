# The Approver picks vault items; agents can't list the vault

Agents can't list or search vault items. They can inspect active tag names, per-tag counts and collection totals (`tags_list`), then call `vault_request({ reason, tags? })`. The Approver picks the items to release on the approve page, which decrypts item summaries locally and offers search, tag filters, a **"Show all vault items"** toggle, and `before` pagination past 200 items.

**Why:** in the first spec, `vault_list_items` gave agents plaintext subjects, senders and attachment filenames **without approval**. For personal mail the subject is often the sensitive part ("biopsy results", bank names, one-time codes). Subjects are also written by third parties, so listing piped attacker-controlled text into agents with no human in the loop. Letting the human pick while exposing only tag names and counts:
- removes plaintext vault metadata entirely (summaries stay sealed);
- puts a human in front of every vault item, including spoofed ones;
- avoids agents guessing nonexistent tag names blindly, while letting the owner override a wrong tag hint on the approve page (no hard server-side tag block, since the owner's explicit selection is authoritative);
- deletes code: no vault listing tool, no list-audit pings, no defanging.

## Considered Options

- **Keep agent-side listing with full plaintext metadata:** ❌ leaks subjects/filenames and opens an unapproved prompt-injection vector (above).
- **Two-step human approval (unlock summaries, then unlock bodies):** ❌ doubles phone-approval friction and state-machine complexity.
- **Minimal plaintext metadata (ID, date, sender domain):** ❌ still leaks and still lacks enough information to pick well.
- **Hard server-side tag enforcement on approve:** ❌ adds server code while blocking the owner from approving an item they filed under another tag.

## Consequences

- The Approver does the searching. Fine at personal scale; the approve page lists 200 items per page (`before` cursor) with a local search box and a "Show all vault items" toggle.
- Tag names and counts are visible to agents via `tags_list` (treat tag names as broad non-sensitive buckets like `tax`, `finance`, `medical`, never specific institutions or diagnoses).
- Tag-scoped approval ("all tax documents") is Select All on a filtered view, not a separate grant mechanism.
