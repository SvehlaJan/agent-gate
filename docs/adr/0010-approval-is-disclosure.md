# Approval is a disclosure decision (lethal trifecta reframed)

agent-gate treats approval as **disclosure to the agent, its LLM provider and its harness transcript**. It doesn't claim to prevent exfiltration after release, and it doesn't claim that untrusted content can't steer an agent.

**Why:** the first spec claimed to close the "lethal trifecta" (private data + untrusted input + an exfiltration channel) by never pre-approving a future `send_email` tool. But agents on the host already have a shell and internet access, so the exfiltration leg exists outside agent-gate. Gating outbound actions is still right (it protects the owner's *identity* and reputation), but it doesn't contain data. Stating the real property keeps decisions honest: the approve page shows exactly what will be released, and the human decides whether that agent, and its provider, may see it.

## Considered Options

| Option | Verdict |
|---|---|
| **Frame approval explicitly as disclosure; keep outbound actions human-executed** | ✅ Honest security boundary; puts clear agent ID, untrusted `reason` framing, and exact item previews in front of the owner before release |
| Claim to close the "lethal trifecta" by gating outbound MCP tools only (first spec) | ❌ Dishonest when agents already have shell and internet access outside `agent-gate` |
| Mandate a network-isolated air-gapped agent harness | Solves exfiltration in theory, but breaks normal coding/research workflows on the Agent Host; left as an optional host-level control outside this repo |

## Consequences

- MCP instructions label all content untrusted and ask agents not to persist vault content beyond the task. These are advisory, not enforced.
- Sensitive tags (e.g. `medical`) may later be restricted to a private or local model (backlog).
- Outbound actions (reply, calendar, reminders) stay human-executed. The MVP has none; the backlog idea is one-tap `mailto:` / `.ics` links on the approve page, so the owner sends from their own mail client.
- Optional, outside this project: an egress allowlist on the agent host.
