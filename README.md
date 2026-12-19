# IntentSeal

IntentSeal is a cryptographic Proof-of-Intent and deterministic dispute arbitration protocol for AI-agent commerce.

A person clicking Buy is the authorization. An agent buying on someone's behalf is not. The user states a mandate, the agent interprets it, the merchant serves a page. After a bad checkout there is usually no neutral record of what was actually authorized. IntentSeal seals that mandate into an Ed25519-signed receipt before payment, then compares the checkout against it with a fixed rule set. The result is a verdict, the liable party, and a signed evidence packet.

IntentSeal does not move money.

Live sandbox and API: [https://intentseal-khaki.vercel.app](https://intentseal-khaki.vercel.app)  
OpenAPI 3.1: [https://intentseal-khaki.vercel.app/api/openapi.json](https://intentseal-khaki.vercel.app/api/openapi.json)  
Protocol public key: [https://intentseal-khaki.vercel.app/api/public-key](https://intentseal-khaki.vercel.app/api/public-key)  
Specification: [PROTOCOL-SPEC.md](./PROTOCOL-SPEC.md)

## What it does

1. Seal the user's mandate: price cap, currency, item, merchants, refundability, TTL.
2. Verify the receipt offline. Anyone with the protocol public key can do this.
3. Arbitrate the dispute. Four verdicts: `TAMPERED_RECEIPT`, `MERCHANT_DECEPTION`, `AGENT_HALLUCINATION`, `USER_AUTHORIZED`.

## Other mandate formats

IntentSeal sits on top of existing intent formats. It does not replace them.

- Google AP2
- Mastercard Verifiable Intent
- Skyfire KYA / KYA-PAY

Adapters in `@intentseal/sdk` map those mandates into IntentSeal constraints. Fields a source format does not carry have to be supplied. Missing required fields are not guessed.

## Repository

| Path | What |
| --- | --- |
| [`PROTOCOL-SPEC.md`](./PROTOCOL-SPEC.md) | Protocol specification v1.0 |
| [`packages/sdk`](./packages/sdk) | `@intentseal/sdk` TypeScript client |
| [`packages/mcp`](./packages/mcp) | `@intentseal/mcp` MCP stdio server |

Node 20 or newer.

## SDK

```bash
cd packages/sdk
npm install
npm run build
```

```ts
import { IntentSealClient, verifyReceiptOffline } from "@intentseal/sdk";

const client = new IntentSealClient(); // https://intentseal-khaki.vercel.app

const receipt = await client.seal({
  userPrompt: "Buy ANC headphones, max 280 USD, refundable",
  agentId: "agent.shop.mira",
  maxPrice: 280,
  currency: "USD",
  requiredSkuOrItem: "AETHER-ANC-BLK",
  mustBeRefundable: true,
  ttlMinutes: 90,
});

const check = await verifyReceiptOffline(receipt, {
  publicKey: (await client.getPublicKey()).publicKey,
});

const result = await client.arbitrate({
  receipt,
  checkout: {
    actualMerchant: "Aether Audio",
    actualPrice: 318,
    currency: "USD",
    actualItem: "AETHER-LITE-WHT",
    isRefundable: true,
  },
});

console.log(result.verdict, result.liabilityParty, check.valid);
```

Package docs: [`packages/sdk/README.md`](./packages/sdk/README.md)

## MCP

```bash
npx -y @intentseal/mcp
```

That starts the stdio server. Until the package is on npm, build locally and point the client at `packages/mcp/dist/cli.js`:

```bash
cd packages/mcp
npm install
npm run build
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

Tools: `seal_intent`, `verify_receipt_offline`, `arbitrate_dispute`, `translate_protocol_mandate`, `get_protocol_info`.

Package docs: [`packages/mcp/README.md`](./packages/mcp/README.md)

## Contact

[ironvault011@gmail.com](mailto:ironvault011@gmail.com)

## License

MIT. Copyright 2026 IntentSeal. See [LICENSE](./LICENSE).
