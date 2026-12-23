# Long-poll + `next_action` instead of MCP Tasks

`vault_request` waits up to `wait_seconds` (default 30 s, max 45 s) for a decision, then returns `pending` with a `request_id` and a `next_action` telling the agent to call `vault_result(..., wait_seconds: 30)` immediately. After first delivery, a release remains re-deliverable to the exact same `agent_id` + `request_id` for a hard 30-second redelivery grace window (never extended, wiped immediately on Kill Switch) so an HTTP timeout dropping the response in flight does not force the owner to re-approve.

**Why:** human approval takes seconds to minutes, longer than typical MCP client tool timeouts (Claude Code defaults to 60 s). The MCP 2025-11-25 spec adds experimental **Tasks** (call now, fetch later) and **URL-mode elicitation**, and Streamable HTTP supports SSE `notifications/progress`, but client support across target harnesses was uneven or adds streaming complexity. Stateless JSON long-polling works with every Streamable HTTP client today.

## Considered Options

| Option | Verdict |
|---|---|
| **Stateless JSON long-poll (`vault_request` + `vault_result`) + `next_action` + 30 s grace** | ✅ Works across every Streamable HTTP MCP client today with zero streaming state; graceful fallback if an LLM pauses and resumes later |
| MCP 2025-11-25 **Tasks** / **URL-mode elicitation** | Cleaner protocol fit in theory, but client support across target harnesses (Claude Code, Antigravity) is still uneven. Revisit once widely supported |
| Streamable HTTP SSE with `notifications/progress` keepalives | Avoids repeated tool turns, but adds SSE framing, reconnect handling, and proxy buffering quirks on both client and DO sides. Deferred |
| Immediate async return (`wait_seconds: 0` only) | Forces at least one extra tool turn even for fast 10-second phone approvals |

## Consequences

- Relies on agents following `next_action` (instructed to poll `vault_result` up to ~3 times, then pause and ask the user to confirm before resuming with the same `request_id` — never spawning duplicate requests). If abandoned, the release expires after 5 minutes.
- The 30 s redelivery grace window introduces no new disclosure risk (same `agent_id`, same `request_id`, already disclosed per [ADR-0010](./0010-approval-is-disclosure.md)) while eliminating lost-in-flight drops.
- **To check in Phase 1:** the actual tool timeouts of both target clients (Claude Code and Antigravity), tuning default `wait_seconds` safely below the lowest client timeout.
- **Revisit** SSE progress keepalives or MCP Tasks once supported reliably by target clients.
