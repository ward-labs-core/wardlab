# Wardlab

**Security for the agentic age, on Solana.**

AI is changing both sides of crypto security. Attackers now use AI to find bugs, write exploits and move stolen funds in seconds. Meanwhile, more and more value sits in wallets controlled by AI agents, which can be prompt-injected into paying an attacker. Human review is too slow for both.

Wardlab is the defense layer that moves at agent speed:

1. **Agent firewall (pre-sign check).** Any AI agent asks Wardlab *before* it signs a transaction. Wardlab decodes and simulates it, checks it against the agent's policy, and answers `safe`, `risky` or `block`, with reasons. It's available as an HTTP API and as an MCP tool, so any MCP-capable agent can plug in. If Wardlab can't be reached, the answer is block.
2. **24/7 watchdog.** Wardlab watches a project's whole on-chain stack, not just its contracts: treasury, programs, upgrade authority, Squads multisig, token mint and agent wallets.
3. **Agentic incident response.** An AI analyst explains every alert in plain English, rates its severity and gives next steps. A fund tracer follows stolen funds to exchanges and bridges so teams can act within minutes.

Built for Solana's Request for Startups: *Security for the agentic age*.

Website: https://wardlab.lol · Code: https://github.com/ward-labs-core/wardlab · X: [@Wardlab_](https://x.com/Wardlab_)

---

## What it catches

| Threat | Rule | Severity |
|---|---|---|
| Program code swapped | `program-upgrade` | critical |
| Upgrade authority stolen or transferred | `program-authority-change` | critical |
| Token mint/owner authority transferred | `token-authority-change` | critical |
| Surprise mint (infinite-mint exploit) | `token-mint` | critical |
| Squads members, threshold or time lock changed | `multisig-change` | critical |
| Spending approval granted to a delegate (incl. hidden in CPIs) | `token-delegate` | high |
| Large SOL/token outflow | `large-outflow` | high/critical |
| Rapid drain (many outflows in a short window) | `rapid-drain` | critical |
| **AI agent pays an address off its allowlist** | `agent-off-script` | high (blocked pre-sign) |
| **Agent calls a program it shouldn't** | `unknown-program` | high (blocked pre-sign) |

Failed transactions are ignored, and duplicate webhook deliveries are dropped. For agent wallets, spend limits apply even to allowlisted recipients, because a hijacked agent can still dump funds into a DEX.

## Quick start

```bash
npm install
cp .env.example .env                                     # fill in keys
cp ward.config.example.json ward.config.json     # your addresses + limits
cp labels.example.json labels.json                       # optional: exchange/bridge labels for tracing
npm start                                                # :8787
```

### Deploy (Railway or any Node host)

```bash
npm run build          # bundles everything into dist/server.mjs
node dist/server.mjs
```

On a host, set these variables instead of using files:

- `HELIUS_API_KEY`, `WEBHOOK_SECRET`, `DASHBOARD_TOKEN`
- `WARD_CONFIG_JSON`: the contents of your config file, as one line

On startup Wardlab registers its own Helius webhook using the host's public URL
(`RAILWAY_PUBLIC_DOMAIN` is detected automatically; elsewhere set `PUBLIC_URL`).
To register manually instead: `npm run register-webhook -- https://your-host/webhook`.

Dashboard: `https://your-ward.example.com/?token=DASHBOARD_TOKEN`

### Dry run against mainnet

```bash
npm start                                   # in one terminal
npm run dry-run                             # builds 5 real unsigned txs for a funded mainnet wallet and checks each one
```

Nothing is signed or sent: Wardlab only simulates (sigVerify off).

### Try it without a chain

```bash
npm run simulate -- --write-config   # writes a demo config
npm start                            # in another terminal
npm run simulate                     # fires 9 simulated attacks/normal txs
```

## Agent firewall API

```http
POST /v1/check
x-api-key: CHECK_API_KEY
{
  "wallet": "<agent public key>",
  "transaction": "<unsigned tx, base64>",
  "policy": {
    "allowlist": ["<addresses it may pay>"],
    "allowedPrograms": ["<program ids it may call>"],
    "maxSolPerTx": 5
  }
}
```

Response:
```json
{ "verdict": "block", "severity": "high",
  "reasons": ["Agent wallet paid an unknown address: …"],
  "simulation": { "ok": true, "solChange": -3000005000 } }
```

Policy can also come from `ward.config.json` (a `kind: "agent"` entry). When the request includes a policy, it overrides the config.

### MCP tool for agents

```json
{
  "mcpServers": {
    "ward": {
      "command": "npx",
      "args": ["tsx", "/path/to/wardlab/src/mcp.ts"],
      "env": { "WARD_URL": "https://your-ward.example.com", "WARD_API_KEY": "…" }
    }
  }
}
```

The agent gets two tools: `ward_check_transaction`, whose description tells it never to sign when the verdict is `block`, and `ward_quantum_audit` (below).

## Wardlab Quantum: exposure audit

On Solana every wallet address is an Ed25519 public key. A large enough quantum computer could recover the private key behind any of them, so every key-backed wallet is exposed the same way. What differs is what each key controls. Solana targets 31 March 2027 for post-quantum recovery keys on mainnet; until then, the strongest moves are removing authorities you don't need and keeping value off hot keys.

The audit maps, for each address you give it:

- **Wallets:** SOL and tokens behind the key, and whether it is the upgrade authority of any program or the mint or freeze authority of any token. Agent wallets are flagged for short-lived session keys.
- **Programs:** whether the upgrade authority is a single key, a program-controlled account such as a multisig, or gone (immutable).
- **Mints:** whether mint and freeze authority are revoked, on a single key or program-controlled.

Each address gets a grade (critical, high, medium, low, info) and concrete actions. Checks the RPC can't run are listed as "not checked", never reported as clean.

```bash
npm run quantum-audit                 # every address in your config
npm run quantum-audit -- <address>    # specific addresses; add --json or --short
```

```bash
curl -X POST $WARD_URL/v1/quantum-audit -H "x-api-key: $CHECK_API_KEY" \
  -H "content-type: application/json" -d '{"addresses":["<wallet, program or mint>"]}'
```

Reverse lookups (which programs and mints a key controls) use `getProgramAccounts`, so use an RPC that allows it, such as Helius.

## Layout

```
src/
  server.ts        webhook receiver, /v1/check, dashboard API
  pipeline.ts      tx → rules → AI triage → store → alert → trace
  rules/           detection rules (one file each)
  check.ts         pre-sign decode + simulate + policy
  quantum.ts       Wardlab Quantum exposure audit
  triage.ts        AI analyst (falls back to rule text without an API key)
  trace.ts         multi-hop fund tracer (Helius history)
  notify.ts        Telegram / Discord
  mcp.ts           MCP server for agents
public/index.html  dashboard
test/              simulated attacks (npm test)
```

## License

MIT. Forked from vael-core (MIT, Vael Labs); see LICENSE. Detection rules are open so anyone can audit what Wardlab looks for.

## Roadmap

- **V1 (this):** watchdog, AI triage, fund tracing, agent pre-sign firewall, MCP tool, quantum exposure audit
- **Wardlab Quantum next:** quantum-safe agent mandates (owner-signed spending rules with short-lived agent session keys), then one-step registration of post-quantum recovery keys for every managed wallet once Solana's recovery program ships
- **V2:** on-chain enforcement, with Squads spending limits and time locks set from Wardlab policies and "hold for review" on large withdrawals
- **V3:** public Solana threat feed, shared attacker-address intel across all protected projects, token-paid premium tiers
