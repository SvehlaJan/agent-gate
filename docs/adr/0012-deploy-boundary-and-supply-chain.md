# Deploy Boundary + supply-chain controls

Cloudflare deploy credentials, external storage credentials (if ever enabled), `wrangler.prod.toml` and production secret changes live only on a trusted Operator Machine, never on the agent host. Because the code itself is written on the agent host (often by AI agents), every deploy is preceded by a diff review, and the Operator Machine avoids executing agent-controlled tooling or caching persistent Cloudflare credentials on disk.

**Why:** a compromised agent can't touch a deployed Worker without Cloudflare credentials, but it *can* change the source and lockfile it pushes — and if the owner also runs shell-capable MCP agents (Claude Code, Antigravity) on the Operator Machine under the same OS user, a prompt injection in an `inbox` email can attempt to tamper with local deploy tooling, shell startup files, or `wrangler.prod.toml`. Four concrete holes in a naive flow:
- `package-lock.json` decides which `wrangler` binary `npx` executes **on the machine holding the Cloudflare credentials**, and a swapped `resolved`/`integrity` pair or extra runtime dependency in `package.json` is easy to overlook.
- devDependencies (`wrangler`, `vitest`, `@cloudflare/vitest-pool-workers`, `typescript`) pull in a huge dependency tree.
- Persistent `wrangler login` OAuth tokens on disk on the Operator Machine would let a prompt-injected local agent run `wrangler deploy` or `wrangler secret put` silently.
- Syncing `private/wrangler.prod.toml` from the Agent Host would let a compromised Agent Host tamper with `PUBLIC_BASE_URL`, `routes`, or `invocation_logs`.

## Decision

- On the Operator Machine, use a **separately installed, version-pinned `wrangler`** (`npm i -g wrangler@<pinned>`), never the repo's `node_modules/.bin`, and run deploys from a **clean shell (`zsh -f`)** with absolute tool paths (`/usr/bin/git`, `/opt/homebrew/bin/op`, pinned `wrangler`).
- **No persistent `wrangler login` on disk:** store a scoped Cloudflare API token in a password manager (e.g. 1Password, biometric-gated) and inject `CLOUDFLARE_API_TOKEN` ephemerally for each deploy/secret command only.
- **Same-host local agents (defense-in-depth + honest residual risk):** when running local agents on the Operator Machine under the same OS user, attach the `agent-gate` MCP server **per-project only** (never globally), enable OS sandboxing (`sandbox-exec` restricting filesystem writes to the active project directory), and require **manual approval of shell/file-write tool calls** (no auto-approve bash). Note explicitly that ephemeral 1Password tokens alone do *not* create a hard OS-user boundary against a same-UID agent if shell commands are approved unsandboxed; this is an accepted residual risk unless deploys are moved to a separate OS user.
- Keep `wrangler.prod.toml` **Operator-Machine-only** (gitignored, never pulled from the Agent Host).
- Install with `npm ci --omit=dev --ignore-scripts`, verify `package-lock.json` resolves `postal-mime` from `https://registry.npmjs.org/postal-mime/-/`, and verify `ls node_modules` contains **only** `postal-mime` (zero extra runtime dependencies).
- Review `/usr/bin/git log -p <last-deployed>..origin/<branch>` before every deploy; any `package-lock.json` change must be explained in its commit message.
- No CI deploys with stored Cloudflare tokens.

## Considered Options

| Option | Verdict |
|---|---|
| **Operator Machine single user + OS agent sandboxing (`sandbox-exec`) + per-project MCP + clean-shell `zsh -f` deploy + ephemeral 1Password token** | ✅ Pragmatic daily DX for running local projects on the MacBook while closing casual tampering and persistent-token theft; same-UID risk is explicitly documented as accepted |
| Separate local macOS `operator` user account for deploys only | Stronger POSIX UID boundary between agents and deploy artifacts, at the cost of Fast User Switching during deploys. Recommended upgrade path if risk tolerance tightens |
| Persistent `wrangler login` OAuth token on disk on the Operator Machine | ❌ Any compromised/prompt-injected local agent under the same user could deploy or read/replace secrets silently |
| GitHub Actions CI deploy with stored Cloudflare API token | ❌ Moves production deploy power to a cloud secret reachable by any compromised branch/workflow change; harder to audit than local diff review |
| Deploy from the Agent Host with a throwaway token | Acceptable only during throwaway spikes with zero production secrets; the Phase 0 spike was deployed from the Operator Machine instead |

## Consequences

- Every production release requires a human diff review, lockfile URL check, `node_modules` inspection, and biometric 1Password unlock on the Operator Machine.
- `private/wrangler.prod.toml` cannot be synced from the Agent Host; binding or migration edits must be mirrored manually during deploy review.
- Same-UID local agents on the Operator Machine rely on OS sandboxing and manual shell approval (never auto-approve bash in `agent-gate`-enabled sessions).
