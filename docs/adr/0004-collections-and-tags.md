# Two collections (`inbox`, `vault`) plus subaddress tags

Items belong to exactly one collection chosen by the recipient address: `inbox` (low sensitivity; agents read freely) or `vault` (sensitive; every read is approved). Finer grouping uses **tags** taken from subaddress parts: `vault+tax+invoice@…` → tags `tax`, `invoice`. Vault approvals can be scoped to tags ("let the agent go through my tax documents").

**Why:** the owner forwards daily low-value mail (job alerts, newsletters, offers, bookings, calendar invites) that agents should act on without friction, and occasional sensitive material (invoices, later medical/finance/tax documents). One approval model for both would mean either constant passphrase unlocks for newsletters or no protection for medical records. Sensitivity is a property of the data, so the boundary follows the data.

Live-tested: Cloudflare routes `spike+tax+invoice@` to the `spike@` rule and passes the full recipient to the Worker.

## Considered Options

- **Trust tiers keyed by plugin type** (first spec: "Tier 1 zero-knowledge vault" vs "Tier 2 credential plugins"): ❌ conflated *where secrets live* with *how sensitive the data is*.
- **Separate collections for forwarded email vs uploaded documents**: ❌ rejected by the owner. A tax invoice is a tax document however it arrived, so tags carry the meaning.
- **Per-agent collection scopes**: ❌ rejected by the owner (all agents may access all collections). A later option is to restrict `medical` to a private/local model.

## Consequences

- Tags are plaintext (needed for filtering). They reveal categories ("has medical items") but never content.
- Fixing a wrong tag means deleting and re-forwarding (tag editing is in the backlog).
