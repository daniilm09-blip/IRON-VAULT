# @intentseal/mcp

MCP server for [IntentSeal](https://intentseal-khaki.vercel.app). Plug it into Cursor, Claude Desktop, Windsurf or the OpenAI Agents SDK and your agent can seal a user's purchase intent before paying, check the receipt offline, and settle a dispute with a signed evidence packet.

Five tools:

| Tool | What it does |
| --- | --- |
| `seal_intent` | Seals the user's mandate (price cap, currency, item, merchants, refundability, TTL) and returns a signed receipt: `receiptId`, `commitmentHash`, `signature`, `keyId`, `sealedAt`. |
| `verify_receipt_offline` | Recomputes the SHA-256 commitment and checks the Ed25519 signature locally with Web Crypto. Never calls the server's verify endpoint. |
| `arbitrate_dispute` | Compares the sealed intent with the actual checkout and returns `MERCHANT_LIABLE`, `AGENT_OPERATOR_LIABLE`, `USER_LIABLE` or `INSUFFICIENT_EVIDENCE`, the failed rule IDs, and a signed evidence packet. |
| `translate_protocol_mandate` | Turns a Google AP2 mandate, Mastercard Verifiable Intent payload, or Skyfire KYA token into an IntentSeal intent. Set `seal: true` to seal it in the same call. |
| `get_protocol_info` | Live node health and the protocol's Ed25519 public key. |

## 30-second quickstart

```bash
npx -y @intentseal/mcp
```

That starts the stdio server. Point your MCP client at it with one of the configs below. Node 20 or newer is required.

From a local checkout:

```bash
npm install && npm run build
node dist/cli.js
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "intentseal": {
      "command": "npx",
      "args": ["-y", "@intentseal/mcp"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "intentseal": {
      "command": "npx",
      "args": ["-y", "@intentseal/mcp"]
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "intentseal": {
      "command": "npx",
      "args": ["-y", "@intentseal/mcp"]
    }
  }
}
```

### OpenAI Agents SDK

```ts
import { MCPServerStdio } from "@openai/agents";

const intentseal = new MCPServerStdio({
  name: "intentseal",
  command: "npx",
  args: ["-y", "@intentseal/mcp"],
});
```

Until the package is on npm, replace `npx -y @intentseal/mcp` with `node` and the absolute path to `dist/cli.js`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `INTENTSEAL_BASE_URL` | `https://intentseal-khaki.vercel.app` | IntentSeal node to talk to. Point it at your own node if you run one. |

```json
{
  "mcpServers": {
    "intentseal": {
      "command": "npx",
      "args": ["-y", "@intentseal/mcp"],
      "env": { "INTENTSEAL_BASE_URL": "https://intentseal-khaki.vercel.app" }
    }
  }
}
```

## Typical flow

1. `seal_intent` with the user's constraints, before the agent pays. Keep the `receipt`.
2. The agent checks out.
3. `arbitrate_dispute` with the `receipt` and the checkout record. Read `liabilityVerdict` and `triggeredRuleIds`.
4. `verify_receipt_offline` on the receipt or the `evidencePacket` to confirm the signatures yourself.

### Verdict mapping

The node reports protocol verdicts; the tool adds a liability verdict next to it:

| `protocolVerdict` | `liabilityVerdict` |
| --- | --- |
| `MERCHANT_DECEPTION` | `MERCHANT_LIABLE` |
| `AGENT_HALLUCINATION` | `AGENT_OPERATOR_LIABLE` |
| `USER_AUTHORIZED` | `USER_LIABLE` |
| `TAMPERED_RECEIPT` | `INSUFFICIENT_EVIDENCE` |

## Offline verification

`verify_receipt_offline` pins the receipt to a trusted key. Pass `publicKey` as PEM, base64, or an Ed25519 JWK; otherwise the key is fetched once from `GET /api/public-key`. The signature and hash checks themselves run in-process. Set `allowUnpinnedKey: true` to check only against the key embedded in the receipt.

## Development

```bash
npm run build
npm run typecheck
npm test        # spawns dist/cli.js and runs the full tool suite against the live node
```

## License

MIT
