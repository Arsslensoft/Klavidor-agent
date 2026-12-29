# Klavidor Agent Access

Phone-approved, zero-trust, post-quantum-hybrid (`kx1` + `sig2`) credential execution for AI agents.

**Invariant 1:** An AI agent never receives, holds, parses, or logs a real credential. The agent holds only a capability handle over a local Unix socket (`ipc1`) and a worthless placeholder string (`klavidor_broker_injected_do_not_use`) for third-party SDK constructors; the privilege-separated runner (`klavidor-agentd`) injects credentials on the wire, enforces REST/GraphQL/body-constraint/SSRF policy, and scrubs all encodings from responses.

## License Split

- **Apache-2.0** (permissive, commercial & closed-source friendly):
  - `crates/klavidor-agent-policy`
  - `crates/klavidor-agent-ipc`
  - `crates/klavidor-agent-client`
  - `crates/klavidor-agent-testkit`
  - `sdk/ts` (`@klavidor/agent`, `@klavidor/agent/adapters`)
  - `sdk/python` (`klavidor-agent`)
  - `presets/v1/`
- **AGPL-3.0-only**:
  - `crates/klavidor-agentd` (privilege-separated runner daemon)
  - `crates/klavidor-agent` (CLI & MCP stdio server)

The full licence texts are in `LICENSES/`.

## Building

The runner takes `kemlock-crypto` from a Klavidor-Server checkout at `../wt/agent-server` (on `main`), next to this repository. CI pins the commit it uses in `.github/workflows/ci.yml` (`SERVER_REF`).

```bash
git clone https://github.com/Arsslensoft/Klavidor-Server.git ../wt/agent-server
git -C ../wt/agent-server checkout "$(sed -n 's/^ *SERVER_REF: //p' .github/workflows/ci.yml)"
cargo test --workspace --locked
cargo build --locked --package klavidor-agent   # the SDK tests drive this binary
(cd sdk/ts && npm test)
(cd sdk/python && python3 -m pytest)
```

## Quick Start (Local Mock Mode — 60 Seconds, Zero Vault Needed)

```bash
# 1. Start local mock runner with fake GitHub & Stripe presets
klavidor-agent dev-mock --socket /tmp/klavidor-mock.sock
export KLAVIDOR_AGENT_SOCK=/tmp/klavidor-mock.sock

# 2. Verify runner & assigned capabilities (zero secrets returned)
klavidor-agent doctor

# 3. Connect via MCP JSON-RPC 2.0 (Claude Code, Cursor, Codex, etc.)
klavidor-agent mcp --agent release-bot
```

## TypeScript SDK (`@klavidor/agent`)

```ts
import Stripe from "stripe";
import { KlavidorAgentClient } from "@klavidor/agent";

await using klavidor = await KlavidorAgentClient.connect({ agent: "billing-bot" });
await using h = await klavidor.http("stripe", { reason: "Refund duplicate charge #123" });

const stripe = new Stripe(h.placeholderKey, {
  httpClient: Stripe.createFetchHttpClient(h.fetch),
});
await stripe.refunds.create({ charge: "ch_123", amount: 1500 });
```

## Python SDK (`klavidor-agent`)

```python
import httpx
from klavidor_agent import AsyncKlavidorClient

async with await AsyncKlavidorClient.connect(agent="triage-bot") as klavidor:
    async with await klavidor.http("github", reason="Read open issues") as h:
        async with httpx.AsyncClient(transport=h.httpx_transport(approval_timeout=120.0)) as client:
            r = await client.get(
                "https://api.github.com/repos/example/repo/issues",
                headers={"Authorization": f"Bearer {h.placeholder_key}"},
            )
```

## Security

[THREAT-MODEL.md](THREAT-MODEL.md) says what the runner defends against, and what it does not. Report a vulnerability privately, on this repository's [Security tab](https://github.com/Arsslensoft/Klavidor-agent/security/advisories/new).

## Specification

Full cryptographic wire formats, policy engine semantics, server relay API, and threat model live in `Klavidor-Server/docs/agent-access.md` (Apache-2.0).
