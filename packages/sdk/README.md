# @intentseal/sdk

TypeScript client for [IntentSeal](https://intentseal-khaki.vercel.app), a proof-of-intent and dispute arbitration protocol for purchases made by AI agents. Zero runtime dependencies, ESM and CommonJS, Node 20+.

## Quickstart

```ts
import { IntentSealClient, verifyReceiptOffline } from "@intentseal/sdk";

const client = new IntentSealClient(); // https://intentseal-khaki.vercel.app
const receipt = await client.seal({ userPrompt: "Buy ANC headphones, max 280 USD, refundable", agentId: "agent.shop.mira", maxPrice: 280, currency: "USD", requiredSkuOrItem: "AETHER-ANC-BLK", mustBeRefundable: true, ttlMinutes: 90 });
const check = await verifyReceiptOffline(receipt, { publicKey: (await client.getPublicKey()).publicKey }); // offline, no API call
const result = await client.arbitrate({ receipt, checkout: { actualMerchant: "Aether Audio", actualPrice: 318, currency: "USD", actualItem: "AETHER-LITE-WHT", isRefundable: true } });
console.log(result.verdict, result.liabilityParty, check.valid); // AGENT_HALLUCINATION AGENT_PLATFORM true
```

## Links

- Live sandbox: https://intentseal-khaki.vercel.app
- OpenAPI 3.1: https://intentseal-khaki.vercel.app/api/openapi.json
- Protocol public key: https://intentseal-khaki.vercel.app/api/public-key
- Protocol specification: [PROTOCOL-SPEC.md](./PROTOCOL-SPEC.md)

## Client

| Method | Endpoint |
| --- | --- |
| `seal(mandate)` | `POST /api/intents/seal` |
| `verify(receipt)` | `POST /api/intents/verify` |
| `arbitrate({ receipt \| receiptId, checkout })` | `POST /api/disputes/arbitrate` |
| `getPublicKey()` | `GET /api/public-key` |
| `getStats()` | `GET /api/stats` |
| `submitPilot(request)` | `POST /api/pilots` |
| `listIntents()`, `getIntent(id)`, `listDisputes()`, `getDispute(id)`, `getHealth()`, `getOpenApi()` | ledger and metadata |

Non-2xx responses throw `IntentSealError` with `status`, `details` and the parsed `body`. Options: `baseUrl`, `fetch`, `headers`, `timeoutMs`.

Offline helpers: `canonicalize`, `computeIntentHash`, `verifyReceiptOffline`, `verifyEvidencePacketOffline`, `verifyEd25519`, `publicKeyFingerprint`.

## Adapters

Turn mandates from other agent-payment formats into an IntentSeal mandate. Each adapter returns `{ mandate, unmapped, fromContext }`. Fields the source format doesn't carry come from the second argument; if a required field is still missing, the adapter throws `AdapterError` listing them.

```ts
import { fromAP2Mandate, fromSkyfireKYA, fromVerifiableIntent } from "@intentseal/sdk";

// Google AP2: IntentMandate, optionally with the CartMandate
const ap2 = fromAP2Mandate({
  intent: { natural_language_description: "Refundable hotel in New York, max 400 USD", merchants: ["Harborlight Hotels"], skus: ["HTL-NYC-REF-0512"], requires_refundability: true, intent_expiry: "2026-12-20T00:00:00Z" },
  cart: { contents: { merchant_name: "Harborlight Hotels", payment_request: { details: { total: { amount: { currency: "USD", value: 400 } } } } } },
  agentId: "agent.travel.helix",
});

// Skyfire KYA-PAY: decoded claims or the compact JWT
const kya = fromSkyfireKYA(kyaPayClaims, { userPrompt: "Buy ANC headphones", requiredSkuOrItem: "AETHER-ANC-BLK" });

// Mastercard Verifiable Intent: decoded L2 mandate claims
const vi = fromVerifiableIntent({ checkout_mandate: l2Checkout, payment_mandate: l2Payment }, { agentId: "agent.vi.1" });

const receipt = await client.seal(ap2.mandate);
```

## Verdicts

| Verdict | Liable party | Recommended action |
| --- | --- | --- |
| `TAMPERED_RECEIPT` | `INVALID_CLAIM` | Reject Chargeback (Invalid Evidence) |
| `MERCHANT_DECEPTION` | `MERCHANT` | Approve Chargeback |
| `AGENT_HALLUCINATION` | `AGENT_PLATFORM` | Auto-Refund |
| `USER_AUTHORIZED` | `USER` | Reject Chargeback (Representment Ready) |

## Development

```bash
npm install
npm run build
npm test   # includes read-only checks against the live API
```

MIT licensed.
