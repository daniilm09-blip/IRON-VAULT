import { test } from "node:test";
import assert from "node:assert/strict";
import { fromAP2Mandate, fromSkyfireKYA, fromVerifiableIntent, AdapterError, minorToMajor } from "../dist/esm/index.js";

const now = new Date("2026-12-19T20:00:00.000Z");

test("fromAP2Mandate maps an IntentMandate plus CartMandate", () => {
  const res = fromAP2Mandate(
    {
      intent: {
        user_cart_confirmation_required: true,
        natural_language_description: "Book a refundable hotel in New York, max 400 USD.",
        merchants: ["Harborlight Hotels", "Northline Suites"],
        skus: ["HTL-NYC-REF-0512"],
        requires_refundability: true,
        intent_expiry: "2026-12-19T22:00:00.000Z",
      },
      cart: {
        contents: {
          id: "cart_1",
          merchant_name: "Harborlight Hotels",
          cart_expiry: "2026-12-19T21:00:00.000Z",
          payment_request: { details: { total: { label: "Total", amount: { currency: "usd", value: 400 } } } },
        },
      },
      agentId: "agent.travel.helix",
    },
    { now },
  );
  assert.deepEqual(res.mandate, {
    userPrompt: "Book a refundable hotel in New York, max 400 USD.",
    agentId: "agent.travel.helix",
    maxPrice: 400,
    currency: "USD",
    requiredSkuOrItem: "HTL-NYC-REF-0512",
    mustBeRefundable: true,
    ttlMinutes: 120,
    allowedMerchants: ["Harborlight Hotels", "Northline Suites"],
  });
  assert.ok(res.unmapped.includes("user_cart_confirmation_required"));
});

test("fromAP2Mandate accepts the A2A data-key envelope and camelCase-free bare intent", () => {
  const res = fromAP2Mandate(
    { "ap2.mandates.IntentMandate": { natural_language_description: "Buy shoes", skus: ["SHOE-1", "SHOE-2"], required_refundability: false, merchants: null } },
    { agentId: "agent.shop", maxPrice: 120, currency: "EUR", now },
  );
  assert.equal(res.mandate.requiredSkuOrItem, "SHOE-1");
  assert.equal(res.mandate.maxPrice, 120);
  assert.equal(res.mandate.ttlMinutes, 60);
  assert.equal(res.mandate.allowedMerchants, undefined);
  assert.deepEqual(res.unmapped, ["skus[1..1]"]);
  assert.ok(res.fromContext.includes("maxPrice"));
});

test("fromAP2Mandate reports missing fields", () => {
  assert.throws(
    () => fromAP2Mandate({ natural_language_description: "Buy something" }),
    (e) => e instanceof AdapterError && e.missing.includes("maxPrice") && e.missing.includes("agentId") && e.missing.includes("requiredSkuOrItem"),
  );
});

function jwt(payload) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc({ alg: "ES256", typ: "kya-pay+jwt" })}.${enc(payload)}.sig`;
}

test("fromSkyfireKYA maps KYA-PAY claims and derives TTL from exp", () => {
  const claims = {
    iss: "https://api.skyfire.xyz",
    sub: "agent-uuid-1",
    aud: "seller-1",
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(now.getTime() / 1000) + 45 * 60,
    jti: "jti-1",
    sdm: "aether-audio.example",
    hid: { email: "buyer@example.com" },
    aid: { id: "agent-uuid-1", name: "Shopping agent" },
    amt: "280",
    cur: "USD",
  };
  const res = fromSkyfireKYA(claims, { userPrompt: "Buy ANC headphones", requiredSkuOrItem: "AETHER-ANC-BLK", mustBeRefundable: true, now });
  assert.deepEqual(res.mandate, {
    userPrompt: "Buy ANC headphones",
    agentId: "agent-uuid-1",
    maxPrice: 280,
    currency: "USD",
    requiredSkuOrItem: "AETHER-ANC-BLK",
    mustBeRefundable: true,
    ttlMinutes: 45,
    allowedMerchants: ["aether-audio.example"],
  });
  assert.ok(res.unmapped.includes("hid"));

  const fromToken = fromSkyfireKYA(jwt(claims), { userPrompt: "Buy ANC headphones", requiredSkuOrItem: "AETHER-ANC-BLK", now });
  assert.deepEqual(fromToken.mandate, { ...res.mandate, mustBeRefundable: false });
  const wrapped = fromSkyfireKYA({ token: jwt(claims) }, { userPrompt: "x", requiredSkuOrItem: "y", now });
  assert.equal(wrapped.mandate.agentId, "agent-uuid-1");
});

test("fromSkyfireKYA on a plain KYA token needs price and currency from context", () => {
  const kya = { sub: "agent-2", aid: { id: "agent-2" }, hid: {} };
  assert.throws(() => fromSkyfireKYA(kya, { now }), (e) => e instanceof AdapterError && e.missing.includes("maxPrice"));
  const ok = fromSkyfireKYA(kya, { maxPrice: 50, currency: "usd", userPrompt: "Pay for API calls", requiredSkuOrItem: "api-access", now });
  assert.equal(ok.mandate.currency, "USD");
  assert.equal(ok.mandate.ttlMinutes, 60);
});

test("fromVerifiableIntent maps L2 checkout and payment mandates", () => {
  const res = fromVerifiableIntent(
    {
      checkout_mandate: {
        vct: "mandate.checkout.open.1",
        exp: Math.floor(now.getTime() / 1000) + 24 * 3600,
        prompt_summary: "Buy wireless headphones under $300 from approved merchants",
        constraints: [
          {
            type: "mandate.checkout.allowed_merchants",
            allowed: [
              { name: "SoundStore", website: "https://soundstore.example" },
              { "...": "undisclosed-hash" },
            ],
          },
          {
            type: "mandate.checkout.line_items",
            items: [{ id: "line-1", acceptable_items: [{ id: "HP-ANC-BLK", title: "ANC headphones" }], quantity: 1 }],
          },
        ],
      },
      payment_mandate: {
        vct: "mandate.payment.open.1",
        constraints: [
          { type: "mandate.payment.amount_range", currency: "USD", max: 30000 },
          { type: "mandate.payment.reference", conditional_transaction_id: "abc" },
        ],
      },
    },
    { agentId: "agent.vi.1", mustBeRefundable: true, now },
  );
  assert.deepEqual(res.mandate, {
    userPrompt: "Buy wireless headphones under $300 from approved merchants",
    agentId: "agent.vi.1",
    maxPrice: 300,
    currency: "USD",
    requiredSkuOrItem: "HP-ANC-BLK",
    mustBeRefundable: true,
    ttlMinutes: 1440,
    allowedMerchants: ["SoundStore"],
  });
  assert.deepEqual(res.unmapped, ["mandate.payment.reference"]);
});

test("fromVerifiableIntent falls back to budget and handles zero-decimal currencies", () => {
  const res = fromVerifiableIntent(
    { vct: "mandate.payment.open.1", prompt_summary: "Top up", constraints: [{ type: "mandate.payment.budget", currency: "JPY", max: 5000 }] },
    { agentId: "a", requiredSkuOrItem: "topup", now },
  );
  assert.equal(res.mandate.maxPrice, 5000);
  assert.equal(res.mandate.currency, "JPY");
  assert.equal(minorToMajor(27999, "USD"), 279.99);
  assert.equal(minorToMajor(1234, "KWD"), 1.234);
});

test("adapter TTL is clamped to the protocol range 1..43200", () => {
  const far = fromAP2Mandate(
    { natural_language_description: "x", skus: ["s"], intent_expiry: "2035-01-01T00:00:00Z" },
    { agentId: "a", maxPrice: 1, currency: "USD", now },
  );
  assert.equal(far.mandate.ttlMinutes, 43200);
  const past = fromAP2Mandate(
    { natural_language_description: "x", skus: ["s"], intent_expiry: "2020-01-01T00:00:00Z" },
    { agentId: "a", maxPrice: 1, currency: "USD", now },
  );
  assert.equal(past.mandate.ttlMinutes, 1);
});
