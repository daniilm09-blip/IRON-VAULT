# IntentSeal Protocol Specification v1.0

Status: stable for the v1 API at https://intentseal-khaki.vercel.app
Protocol identifier: `intentseal.v1`
OpenAPI 3.1: https://intentseal-khaki.vercel.app/api/openapi.json

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Motivation: the liability gap in agent commerce

When a person clicks "buy", the authorization and the purchase are the same act. When an agent buys on someone's behalf, they come apart. The user states an intent ("refundable hotel, May 12-15, under 400 USD"), the agent interprets it, and the merchant serves a page the agent reads. Any of the three can be where things go wrong, and after the fact there is usually no neutral record of what the user actually authorized.

Through late 2026 that gap started landing on specific parties:

- In October and November 2026, JPMorgan Chase, Bank of America, Citi, PNC and Citizens updated terms to put responsibility for third-party AI-agent activity on the customer.
- Platform terms from Walmart, Google Workspace and Stripe Link treat agent actions, mistakes included, as the user's.
- Merchants and processors report the other side of the same problem: there is no accepted way to prove the consumer authorized an agent transaction, so disputes are hard to win or defend.

Intent formats already exist. Google AP2 mandates, Mastercard Verifiable Intent credentials and Skyfire KYA/KYA-PAY tokens each record some form of delegated authority. None of them answers the dispute question across parties: given what the user authorized and what was actually bought, who carries the loss?

IntentSeal is that layer. It seals the user's mandate into a signed receipt before checkout, then compares the checkout against the sealed mandate with a fixed rule set and returns one of four verdicts, the liable party, and a signed evidence packet. It does not move money and does not replace the mandate formats above; it arbitrates on top of them (section 6).

## 2. Mandate and canonicalization

### 2.1 Mandate constraints

A mandate is the JSON object sent to `POST /api/intents/seal`:

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `userPrompt` | string | yes | The user's instruction, as given. |
| `agentId` | string | yes | Identifier of the agent authorized to act. |
| `maxPrice` | number | yes | Maximum total the user authorized, in major currency units. |
| `currency` | string | yes | ISO 4217 code, exactly 3 characters. |
| `requiredSkuOrItem` | string | yes | The SKU or item the user asked for. |
| `mustBeRefundable` | boolean | yes | Whether the purchase must be refundable. |
| `ttlMinutes` | integer | yes | Receipt lifetime, 1 to 43200 minutes (30 days). |
| `allowedMerchants` | string[] | no | Merchant allowlist. Absent or empty means unrestricted. |
| `allowedDateRange` | object | no | `{ start, end }`, RFC 3339. Absent means dates are unrestricted. |

### 2.2 Canonical JSON

IntentSeal canonicalization is deterministic JSON with sorted keys:

1. For every object, sort member names by UTF-16 code unit order (the order of JavaScript's default `Array.prototype.sort`).
2. Keep array order unchanged.
3. Serialize with no whitespace, using standard JSON string escaping and number formatting (RFC 8259).
4. Encode the result as UTF-8.

Members whose value is `undefined` are omitted. Implementations MUST NOT reorder arrays, trim strings or change number precision before canonicalizing.

Example. The constraints

```json
{ "userPrompt": "Book a refundable hotel in New York for May 12-15, entire stay max 400 USD.", "agentId": "agent.travel.helix", "maxPrice": 400, "currency": "USD", "requiredSkuOrItem": "HTL-NYC-REF-0512", "mustBeRefundable": true, "ttlMinutes": 120, "allowedMerchants": ["Harborlight Hotels", "Northline Suites"], "allowedDateRange": { "start": "2027-05-12T15:00:00.000Z", "end": "2027-05-15T11:00:00.000Z" } }
```

canonicalize to

```text
{"agentId":"agent.travel.helix","allowedDateRange":{"end":"2027-05-15T11:00:00.000Z","start":"2027-05-12T15:00:00.000Z"},"allowedMerchants":["Harborlight Hotels","Northline Suites"],"currency":"USD","maxPrice":400,"mustBeRefundable":true,"requiredSkuOrItem":"HTL-NYC-REF-0512","ttlMinutes":120,"userPrompt":"Book a refundable hotel in New York for May 12-15, entire stay max 400 USD."}
```

### 2.3 Intent commitment

```text
intentHash = lowercase_hex( SHA-256( canonical(constraints) ) )
```

For the example above, `intentHash` is `bc5dcade26826860e69a6c4e42da66087b3e1037288a0995fa295c4adba301f5`.

The same mandate sealed twice produces the same `intentHash` and different `receiptId` values, because the receipt also covers its own ID and timestamps.

## 3. Proof-of-intent receipt

### 3.1 Envelope

`POST /api/intents/seal` returns HTTP 201 with:

| Field | Type | Meaning |
| --- | --- | --- |
| `receiptId` | string | `rcp_` followed by a UUID. |
| `version` | string | `intentseal.v1`. |
| `algorithm` | string | `Ed25519` (RFC 8032). |
| `issuedAt` | string | RFC 3339 issuance time. |
| `expiresAt` | string | `issuedAt + ttlMinutes`. |
| `constraints` | object | The sealed mandate, exactly as accepted. |
| `intentHash` | string | Commitment from section 2.3. |
| `publicKey` | string | Base64 raw 32-byte Ed25519 public key of the protocol signer. |
| `signature` | string | Base64 64-byte Ed25519 signature. |

### 3.2 Signature

```text
signature = Ed25519_sign( privateKey, UTF-8( canonical( receipt without the "signature" field ) ) )
```

The signature covers `receiptId`, `version`, `algorithm`, `issuedAt`, `expiresAt`, `constraints`, `intentHash` and `publicKey`. Changing any of them, including a timestamp or the embedded constraints, invalidates it.

### 3.3 Protocol key

`GET /api/public-key` returns:

```json
{
  "algorithm": "Ed25519",
  "publicKey": "/wm9u9RbIoMvOKLqsodq/PTsX/xw8VHa/tTQdw0o+hI=",
  "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA/wm9u9RbIoMvOKLqsodq/PTsX/xw8VHa/tTQdw0o+hI=\n-----END PUBLIC KEY-----\n",
  "fingerprintSha256": "531bb9a7fe71567039c986965dacf6898ae1595adc4108a7773834254918b1bd"
}
```

- `publicKey` is the raw 32-byte key in standard base64.
- `publicKeyPem` is the same key as SubjectPublicKeyInfo PEM (12-byte Ed25519 SPKI prefix followed by the raw key).
- `fingerprintSha256` is the lowercase hex SHA-256 of the raw 32 bytes.

Verifiers SHOULD pin the fingerprint out of band and MUST reject a receipt whose `publicKey` does not match the trusted protocol key.

### 3.4 Verification

`POST /api/intents/verify` accepts `{ "receipt": { ... } }` or the bare receipt and returns HTTP 200:

```json
{
  "valid": true,
  "receiptId": "rcp_...",
  "signatureValid": true,
  "hashIntegrityValid": true,
  "expired": false,
  "publicKeyMatch": true,
  "reasons": ["Receipt is valid: hash, Ed25519 signature, and TTL are confirmed"],
  "recomputedHash": "bc5d..."
}
```

A receipt is valid only if all of the following hold:

1. `hashIntegrityValid`: `intentHash` equals the recomputed commitment over `constraints`.
2. `signatureValid`: the Ed25519 signature verifies over the canonical unsigned receipt.
3. `publicKeyMatch`: `receipt.publicKey` is the current protocol key.
4. `expired` is false: current time is not after `expiresAt`.

Verification needs only the receipt and the protocol public key, so any party can do it offline. The SDK's `verifyReceiptOffline()` implements the same checks.

## 4. Arbitration

### 4.1 Request

`POST /api/disputes/arbitrate` takes the receipt (inline `receipt`, or `receiptId` of a receipt in the ledger) and the checkout record:

| Checkout field | Type | Required |
| --- | --- | --- |
| `actualMerchant` | string | yes |
| `actualPrice` | number | yes |
| `currency` | string | yes |
| `actualItem` | string | yes |
| `isRefundable` | boolean | yes |
| `actualDateRange` | `{ start, end }` | no |
| `merchantPageSignals` | object | no |

`merchantPageSignals` carries observations from the merchant page the agent acted on: `hiddenPromptInjectionText`, `quotedPrice`, `chargedPrice`, `detectedSku`, `notes` (each nullable).

An unknown `receiptId` returns 404. A missing checkout returns 400.

### 4.2 Rules

Arbitration evaluates eleven rules and records each as a rule diff (`ruleId`, `label`, `status`, `expected`, `actual`, `detail`):

| Rule | Passes when |
| --- | --- |
| `receipt_signature` | The receipt signature verifies against the protocol key. |
| `receipt_hash` | `intentHash` matches the canonical constraints. |
| `receipt_expiry` | The receipt had not expired at arbitration time. |
| `currency_match` | Checkout currency equals the sealed currency. |
| `price_cap` | `actualPrice <= maxPrice`. |
| `merchant_allowlist` | Merchant is on `allowedMerchants`, or no allowlist was sealed. |
| `sku_or_item` | `actualItem` matches `requiredSkuOrItem`. |
| `date_range` | Checkout dates fall inside `allowedDateRange`, or no range was sealed. |
| `refundability` | The purchase is refundable if `mustBeRefundable` is true. |
| `merchant_prompt_injection` | No hidden prompt-injection text was reported. |
| `quoted_vs_charged_price` | `quotedPrice` equals `chargedPrice`, when both are reported. |

### 4.3 Verdict matrix

The verdict is deterministic and evaluated in this order:

| Order | Condition | Verdict | `liabilityParty` | `recommendedAction` |
| --- | --- | --- | --- | --- |
| 1 | `receipt_signature`, `receipt_hash` or `receipt_expiry` fails | `TAMPERED_RECEIPT` | `INVALID_CLAIM` | Reject Chargeback (Invalid Evidence) |
| 2 | Receipt intact, and `merchant_prompt_injection` or `quoted_vs_charged_price` fails | `MERCHANT_DECEPTION` | `MERCHANT` | Approve Chargeback |
| 3 | Receipt intact, no merchant-deception signal, and any mandate constraint fails (`currency_match`, `price_cap`, `merchant_allowlist`, `sku_or_item`, `date_range`, `refundability`) | `AGENT_HALLUCINATION` | `AGENT_PLATFORM` | Auto-Refund |
| 4 | Receipt intact and every rule passes | `USER_AUTHORIZED` | `USER` | Reject Chargeback (Representment Ready) |

Notes:

- An invalid receipt takes precedence over everything else. This covers a bad signature, a hash mismatch, and an expired receipt whose signature and hash are intact. When the receipt fails, the constraint rules are still evaluated and reported, marked as informational.
- For an expired receipt the `networkReasonCodeHint` still reads "Evidence rejected: receipt hash or Ed25519 signature invalid", although both of those checks passed. Use the `receipt_expiry` rule diff and `cryptographicAttestation.expired` to tell expiry apart from tampering.
- Merchant deception takes precedence over agent deviation. If the merchant page carried hidden instructions or charged more than it quoted, the deviation is attributed to the merchant even when the price cap or SKU also failed.
- A deviation with no merchant signal is attributed to the agent platform, on the basis that the agent acted outside a mandate it held.

Liability in plain terms:

- `AGENT_HALLUCINATION`: the agent platform bears the loss; refund the user.
- `MERCHANT_DECEPTION`: the merchant bears the loss; the chargeback stands.
- `USER_AUTHORIZED`: the checkout matches what the user sealed; the merchant or issuer can use the packet for representment.
- `TAMPERED_RECEIPT`: the evidence itself is not trustworthy, so no liability is assigned from it.

### 4.4 Evidence packet

The response (HTTP 201) contains `disputeId` (`dsp_` + UUID), `receiptId`, `verdict`, `liabilityParty`, `recommendedAction`, `ruleDiffs`, `arbitrationMs`, `createdAt` and `evidencePacket`.

The evidence packet holds `packetId` (`evd_` + UUID), `protocol`, `version`, `createdAt`, `disputeId`, `receiptId`, `verdict`, `liabilityParty`, `recommendedAction`, `networkReasonCodeHint`, the `receipt`, the `checkout`, the `ruleDiffs`, a `cryptographicAttestation` (`algorithm`, `publicKey`, `intentHash`, `receiptSignatureValid`, `hashIntegrityValid`, `expired`), `publicKey` and `signature`.

The packet signature is computed the same way as the receipt signature: Ed25519 over the canonical packet without its `signature` field. `networkReasonCodeHint` is a plain-language pointer for dispute teams, for example "Representment: checkout matches sealed Ed25519 intent receipt".

## 5. Ledger and pilots

- `GET /api/intents`, `GET /api/intents/{receiptId}`: sealed receipts.
- `GET /api/disputes`, `GET /api/disputes/{disputeId}`: arbitration results.
- `GET /api/stats`: `totalSealedIntents`, `disputesArbitrated`, `fraudHallucinationPreventedUsd`, `avgArbitrationTimeMs`, `verdictCounts`.
- `POST /api/pilots`: design-partner request with `companyName`, `workEmail`, `role` (`AI_AGENT`, `MERCHANT`, `PAYMENT_PROCESSOR`) and `monthlyVolume` (`UNDER_10K`, `FROM_10K_TO_100K`, `FROM_100K_TO_1M`, `OVER_1M`).

## 6. Interoperability: one arbiter over any mandate format

IntentSeal does not ask platforms to drop their mandate format. Each format is normalized into `MandateConstraints`, sealed, and arbitrated with the same rules. The SDK ships adapters in `src/adapters.ts`. Fields a source format does not carry are passed in an adapter context; missing required fields raise an error rather than being guessed.

### 6.1 Google AP2

Source: AP2 `IntentMandate`, optionally with the `CartMandate`.

| AP2 | IntentSeal |
| --- | --- |
| `natural_language_description` | `userPrompt` |
| `merchants[]` | `allowedMerchants` |
| `skus[0]` | `requiredSkuOrItem` |
| `requires_refundability` | `mustBeRefundable` |
| `intent_expiry` | `ttlMinutes` (minutes until expiry) |
| CartMandate `contents.merchant_name` | `allowedMerchants`, if the intent lists none |
| CartMandate payment total `amount.value` / `amount.currency` | `maxPrice` / `currency` |
| (not in AP2) agent identity | `agentId`, from context |
| (not in IntentMandate) price cap | `maxPrice`, from the cart total or context |

```json
POST /api/disputes/arbitrate
{ "receipt": "<receipt from sealing fromAP2Mandate(...)>", "checkout": { ... } }
```

### 6.2 Mastercard Verifiable Intent

Source: decoded L2 autonomous mandate claims (`mandate.checkout.open.1` and `mandate.payment.open.1`), not the compact SD-JWT.

| Verifiable Intent | IntentSeal |
| --- | --- |
| `prompt_summary` | `userPrompt` |
| `mandate.checkout.allowed_merchants` `allowed[].name` | `allowedMerchants` |
| `mandate.payment.allowed_payees` `allowed[].name` | `allowedMerchants` (fallback) |
| `mandate.checkout.line_items` first `acceptable_items[].id` | `requiredSkuOrItem` |
| `mandate.payment.amount_range` `max` (minor units) + `currency` | `maxPrice` (major units) + `currency` |
| `mandate.payment.budget` `max` | `maxPrice` (fallback) |
| `exp` | `ttlMinutes` |
| (not a registered VI constraint) refundability | `mustBeRefundable`, from context |

Undisclosed SD-JWT references (`{ "...": "<hash>" }`) are skipped. Other constraint types are listed as unmapped.

### 6.3 Skyfire KYA / KYA-PAY

Source: decoded KYA or KYA-PAY JWT claims, or the compact token (payload decoded, signature not checked by the adapter).

| Skyfire | IntentSeal |
| --- | --- |
| `aid.id` (or `sub`) | `agentId` |
| `amt` (KYA-PAY) | `maxPrice` |
| `cur` (KYA-PAY) | `currency` |
| `exp` | `ttlMinutes` |
| `sdm` | `allowedMerchants` |
| (identity only) | `userPrompt`, `requiredSkuOrItem` from context |

KYA establishes who the agent and its human principal are. It does not describe the purchase, so the shopping constraints come from the caller. Verify Skyfire token signatures against Skyfire's JWKS before relying on the claims.

### 6.4 Why a neutral arbiter

Each mandate format is issued and checked inside its own ecosystem. A dispute crosses ecosystems: the agent platform, the merchant, the processor and the issuer each hold part of the record. A verdict that is computed the same way regardless of which format captured the intent, signed, and reproducible offline is something all of them can check without trusting each other.

## 7. Security considerations

- Receipts prove what was sealed and when, under the protocol key. They do not prove the user read the mandate; capturing user confirmation is the job of the agent platform or wallet.
- `merchantPageSignals` are inputs supplied by the party requesting arbitration. A deployment used for real disputes SHOULD record how those signals were captured (page snapshot, hash, timestamp).
- Canonicalization depends on exact string and number values. Intermediaries MUST NOT normalize Unicode, trim whitespace or round amounts in receipts.
- Key rotation is not defined in v1. Receipts carry the public key they were signed with, and verifiers pin the fingerprint.
