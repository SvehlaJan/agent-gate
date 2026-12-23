# Minimal Telegram notifications

Telegram receives only the agent ID, the requested tags, the approve link and the expiry. It never receives the reason, subjects, senders or any content. Messages are plain text with link previews disabled. Error alerts (`NOTIFY_ON_ERRORS`) fire only for post-auth ingest failures and unexpected `5xx`, throttled to 1 per 15 minutes per error key — never for unauthenticated spoofs (preventing spam floods from starving approval pings; rejected owner forwards already bounce directly back to the owner's mailbox).

**Why:** Telegram bot chats are not end-to-end encrypted. The first spec sent subjects and agent-written reasons, which leaked metadata to Telegram, and the reason is agent-controlled text that can carry phishing links or context the agent shouldn't send anywhere. Showing the reason only after unlock removes the leak *and* the URL-defanging and HTML-escaping code.

## Considered Options

- **Subjects and reasons with defanging** (first spec): ❌ leak plus extra code.
- **Web Push (end-to-end encrypted payloads to the browser) or ntfy:** better privacy, more moving parts (service worker, VAPID keys, subscription storage). Backlog: "fallback / alternative notifiers".

## Consequences

- Telegram still learns *when* an agent asks for vault access and *which broad tags* were requested, so tag names should remain non-sensitive buckets (`tax`, `finance`, `medical`).
- Approval UX relies on disabling Telegram's in-app browser on mobile so approve links open in the primary browser with password-manager autofill.
- Telegram outages block new vault requests (failed pings roll back the pending request rather than leaving an invisible request dangling).
