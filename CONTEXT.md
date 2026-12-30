# agent-gate

A mail drop and human-approved vault through which AI agents receive the owner's forwarded email and uploaded documents as PII-anonymized Markdown, while sensitive items and raw un-anonymized files stay unreadable until the owner approves their release.

## Language

### Items

**Item**:
One stored email or uploaded document (`kind: "email" | "document"`) belonging to exactly one Collection and carrying zero or more Tags.
_Avoid_: Record, entry, vault item (when it may be in the inbox)

**Collection**:
The sensitivity class of an Item, `inbox` or `vault`, chosen by the address it was forwarded to.
_Avoid_: Tier, folder, bucket

**Inbox**:
The Collection for low-sensitivity Items that agents may list and read without approval.
_Avoid_: Open vault, public collection

**Vault**:
The Collection for sensitive Items that the server can't decrypt and agents receive only through an approved Access Request.
_Avoid_: Tier 1, secure inbox

**Tag**:
A short lowercase label on an Item, taken from the `+` parts of the recipient address, used to scope listing and approval.
_Avoid_: Label, category, folder

**Item Metadata**:
The plaintext summary (sender, best-effort `forwarded_from`, subject, date, attachment descriptors) of an Inbox Item that agents can list and filter.
_Avoid_: Preview, snippet, headers

**Item Summary**:
The same summary for a Vault Item, but sealed, so only the Approver's browser can read it.
_Avoid_: Vault metadata

### Keys & Envelopes

**Sealed Envelope**:
A versioned encrypted container holding either an Item's body or (for the Vault) its separately stored Item Summary.
_Avoid_: Ciphertext blob, encrypted payload

**Item Key**:
The random per-Item symmetric key that seals a Vault Item; it is wrapped by the Vault Key.
_Avoid_: DEK (in prose), content key

**Vault Key**:
The asymmetric keypair whose public half seals Vault Items and whose private half exists unwrapped only in the Approver's browser.
_Avoid_: Master key, recovery key

**Wrapped Key**:
The Vault Key's private half, encrypted under a key derived from the Approver's passphrase, as stored by the server.
_Avoid_: Keyring, escrow

**Inbox Key**:
The server-held symmetric key that seals Inbox Items.
_Avoid_: Server key (ambiguous)

### Access

**Access Request**:
An agent's short-lived ask for either Vault access (`kind: "vault"`, carrying a reason, optional Tags, date hints, and optional `raw: true`) or raw Inbox access (`kind: "inbox_raw"`, requesting un-anonymized text, raw HTML, or attachments for 1..10 Inbox Items).
_Avoid_: Ticket, approval request, permission prompt

**Approval**:
The Approver's decision on an Access Request: either the set of Vault Items (and release mode: anonymized Markdown or raw) or Inbox Item parts picked for release, or a denial.
_Avoid_: Grant, consent, pre-approval

**Release**:
The short-lived, in-memory delivery of approved Items to the requesting agent (for Vault Markdown releases, `itemKey` is verified and immediately zeroed before committing to `GateDO` RAM; for raw releases, selected attachment descriptors and optional Vault Item Keys stay in RAM only); after first read it stays available for a hard 30-second redelivery grace window (never extended), then is deleted from RAM and SQLite.
_Avoid_: Cached read, session grant

**Download Token**:
A random 256-bit, strictly single-use capability URL token (`/d/:token`, 3-minute TTL) in `GateDO` RAM minted only on approved raw releases (`vault_request({ raw: true })` or `inbox_raw_request`) through which an agent downloads one decrypted attachment from blob storage without exposing its bearer token to shell commands.
_Avoid_: Pre-signed URL, public link

**Kill Switch**:
The Approver-controlled setting that blocks all agent access at once.
_Avoid_: Panic mode, lockout

### Principals & Boundaries

**Agent**:
An MCP client identified by its own bearer token; it can read the Inbox and create Access Requests.
_Avoid_: Bot, user, worker

**Approver**:
The owner on a trusted device who unlocks the Vault Key in the browser and decides Access Requests.
_Avoid_: Admin, reviewer

**Operator Machine**:
The trusted computer that alone deploys and changes production secrets (using ephemeral password-manager Cloudflare API tokens rather than persistent `wrangler login` on disk) and holds `wrangler.prod.toml`.
_Avoid_: CI, build server

**Agent Host**:
The semi-trusted machine where Agents run and where code is written; it holds only its own Agent tokens (no deploy credentials, blob-storage credentials or `wrangler.prod.toml`).
_Avoid_: Dev box, server

**Deploy Boundary**:
The rule that Cloudflare deploy credentials, external blob-storage credentials and `wrangler.prod.toml` never exist on the Agent Host, and deploy tokens are never cached persistently on disk even on the Operator Machine.
_Avoid_: Production access policy
