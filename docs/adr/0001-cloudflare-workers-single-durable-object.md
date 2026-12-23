# Cloudflare Workers + one SQLite Durable Object

agent-gate runs as one Cloudflare Worker (email handler, MCP endpoint, web UI) plus a single SQLite-backed Durable Object (`GateDO`) for all state.

**Why:** receiving email is the hard part. Cloudflare Email Routing turns "an address that runs code" into configuration, with no MX server to operate, free TLS on a custom domain, and single-writer strongly consistent state. It also suits a portfolio project others can deploy themselves.

## Considered Options

| Option | Verdict |
|---|---|
| **Cloudflare Workers + DO** | ✅ Email ingress included; zero ops; isolates the vault from homelab/tailnet blast radius; a few \$/month |
| Homelab process + Tailscale-only access | Avoids public exposure and DO eviction quirks, but the Agent Host shares the tailnet — so an Agent Host compromise lands inside the same tailnet as the homelab unless strict Tailscale ACLs isolate it. Also still needs a Cloudflare email shim, plus home uptime and patching. **Revisit** only when Remote Adapters (WhatsApp, local mail bridge) put the homelab in the trust chain anyway |
| Homelab + Proton Bridge (read the real mailbox over IMAP) | ❌ Exposes the entire mailbox to the gate; loses curation by forwarding (the vault holds only what the owner forwarded) |
| Small separate VPS | ❌ Needs its own mail setup and patching; the downsides of both other options |
| Gate on the agent host | ❌ Same trust zone as the adversary |

## Consequences

- Durable Object semantics shape the design: in-memory state can be evicted, hence persisted `access_requests`, the `ctx.waitUntil` keepalive, and `AbortSignal` forwarding via `stub.fetch`.
- Cloudflare is the trust anchor: it serves the JS, terminates TLS and sees mail as it arrives. "Zero-knowledge" covers data at rest only ([0005](./0005-zero-knowledge-vault-server-key-inbox.md)).
- Miniflare differs from production exactly where it's risky (eviction, Email Routing headers, PBKDF2 cap), so each phase ends with a real-deploy check.
