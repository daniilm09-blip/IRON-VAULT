import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import {
  IntentSealClient,
  IntentSealError,
  canonicalize,
  computeIntentHash,
  verifyReceiptOffline,
  verifyEvidencePacketOffline,
  publicKeyFingerprint,
  normalizePublicKey,
} from "../dist/esm/index.js";

const require = createRequire(import.meta.url);

/** Records calls and replays canned responses. */
function mockFetch(handler) {
  const calls = [];
  const fn = async (url, init = {}) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body ? JSON.parse(init.body) : undefined });
    const r = await handler(url, init, calls.length);
    return new Response(typeof r.body === "string" ? r.body : JSON.stringify(r.body ?? {}), {
      status: r.status ?? 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { fn, calls };
}

const mandate = {
  userPrompt: "Buy Aether ANC Black headphones, max 280 USD, refundable.",
  agentId: "agent.shop.mira",
  maxPrice: 280,
  currency: "USD",
  allowedMerchants: ["Aether Audio"],
  requiredSkuOrItem: "AETHER-ANC-BLK",
  mustBeRefundable: true,
  ttlMinutes: 90,
};

const checkout = { actualMerchant: "Aether Audio", actualPrice: 249, currency: "USD", actualItem: "AETHER-ANC-BLK", isRefundable: true };

test("canonicalize sorts keys recursively and keeps array order", () => {
  assert.equal(canonicalize({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: "x" } }), '{"a":{"c":"x","d":[3,{"y":2,"z":1}]},"b":1}');
  assert.equal(canonicalize({ s: "quote \" and \u00e9", n: null, t: true }), '{"n":null,"s":"quote \\\" and \u00e9","t":true}');
});

test("seal posts the mandate to /api/intents/seal and returns the receipt", async () => {
  const receipt = { receiptId: "rcp_1", version: "intentseal.v1" };
  const { fn, calls } = mockFetch(() => ({ status: 201, body: receipt }));
  const client = new IntentSealClient({ baseUrl: "https://example.test/", fetch: fn });
  const out = await client.seal(mandate);
  assert.deepEqual(out, receipt);
  assert.equal(calls[0].url, "https://example.test/api/intents/seal");
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].headers["content-type"], "application/json");
  assert.deepEqual(calls[0].body, mandate);
});

test("verify wraps the receipt as { receipt }", async () => {
  const { fn, calls } = mockFetch(() => ({ body: { valid: true } }));
  const client = new IntentSealClient({ fetch: fn });
  await client.verify({ receiptId: "rcp_1" });
  assert.equal(calls[0].url, "https://intentseal-khaki.vercel.app/api/intents/verify");
  assert.deepEqual(calls[0].body, { receipt: { receiptId: "rcp_1" } });
});

test("arbitrate accepts receipt or receiptId and rejects neither", async () => {
  const { fn, calls } = mockFetch(() => ({ status: 201, body: { verdict: "USER_AUTHORIZED" } }));
  const client = new IntentSealClient({ fetch: fn });
  await client.arbitrate({ receiptId: "rcp_1", checkout });
  await client.arbitrate({ receipt: { receiptId: "rcp_2" }, checkout });
  assert.equal(calls[0].url.endsWith("/api/disputes/arbitrate"), true);
  assert.deepEqual(calls[0].body, { receiptId: "rcp_1", checkout });
  assert.deepEqual(calls[1].body, { receipt: { receiptId: "rcp_2" }, checkout });
  await assert.rejects(() => client.arbitrate({ checkout }), (e) => e instanceof IntentSealError && /receipt/.test(e.message));
  await assert.rejects(() => client.arbitrate({ receiptId: "rcp_1" }), (e) => e instanceof IntentSealError);
  assert.equal(calls.length, 2);
});

test("getPublicKey, getStats, ledger and health use GET", async () => {
  const { fn, calls } = mockFetch((url) => {
    if (url.endsWith("/api/intents")) return { body: { items: [{ receiptId: "a" }] } };
    if (url.includes("/api/intents/")) return { body: { receiptId: "rcp/with space" } };
    return { body: { ok: true } };
  });
  const client = new IntentSealClient({ fetch: fn, headers: { "x-request-id": "t" } });
  await client.getPublicKey();
  await client.getStats();
  await client.getHealth();
  assert.deepEqual(await client.listIntents(), [{ receiptId: "a" }]);
  await client.getIntent("rcp/with space");
  await client.listDisputes();
  await client.getDispute("dsp_1");
  assert.deepEqual(calls.map((c) => c.method), Array(7).fill("GET"));
  assert.deepEqual(
    calls.map((c) => new URL(c.url).pathname),
    ["/api/public-key", "/api/stats", "/api/health", "/api/intents", "/api/intents/rcp%2Fwith%20space", "/api/disputes", "/api/disputes/dsp_1"],
  );
  assert.equal(calls[0].headers["x-request-id"], "t");
});

test("submitPilot posts to /api/pilots", async () => {
  const pilot = { companyName: "Example", workEmail: "dev@example.com", role: "MERCHANT", monthlyVolume: "UNDER_10K" };
  const { fn, calls } = mockFetch(() => ({ status: 201, body: { ...pilot, pilotId: "plt_1", createdAt: "x", status: "received" } }));
  const client = new IntentSealClient({ fetch: fn });
  const rec = await client.submitPilot(pilot);
  assert.equal(rec.status, "received");
  assert.equal(calls[0].url.endsWith("/api/pilots"), true);
  assert.deepEqual(calls[0].body, pilot);
});

test("API errors surface status, message and details", async () => {
  const { fn } = mockFetch(() => ({ status: 400, body: { error: "Invalid request", details: ["agentId is required and must be a non-empty string"] } }));
  const client = new IntentSealClient({ fetch: fn });
  await assert.rejects(
    () => client.seal({}),
    (e) => {
      assert.ok(e instanceof IntentSealError);
      assert.equal(e.status, 400);
      assert.deepEqual(e.details, ["agentId is required and must be a non-empty string"]);
      assert.match(e.message, /Invalid request \(HTTP 400\): agentId/);
      return true;
    },
  );
});

test("404 and non-JSON errors are reported", async () => {
  const { fn } = mockFetch((url) =>
    url.includes("missing") ? { status: 404, body: { error: "Receipt not found", receiptId: "missing" } } : { status: 502, body: "Bad gateway" },
  );
  const client = new IntentSealClient({ fetch: fn });
  await assert.rejects(() => client.getIntent("missing"), (e) => e.status === 404 && e.message.startsWith("Receipt not found"));
  await assert.rejects(() => client.getStats(), (e) => e.status === 502 && e.body === "Bad gateway");
});

test("network failures become IntentSealError with status 0", async () => {
  const client = new IntentSealClient({ fetch: async () => { throw new TypeError("fetch failed"); } });
  await assert.rejects(() => client.getStats(), (e) => e instanceof IntentSealError && e.status === 0 && /fetch failed/.test(e.message));
});

test("requests time out", async () => {
  const client = new IntentSealClient({
    timeoutMs: 20,
    fetch: (_url, init) => new Promise((_res, rej) => init.signal.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" })))),
  });
  await assert.rejects(() => client.getStats(), (e) => e.status === 0 && /timed out/.test(e.message));
});

test("CommonJS build loads and exposes the same API", () => {
  const cjs = require("../dist/cjs/index.js");
  for (const name of ["IntentSealClient", "IntentSealError", "verifyReceiptOffline", "fromAP2Mandate", "fromSkyfireKYA", "fromVerifiableIntent"]) {
    assert.equal(typeof cjs[name], "function", name);
  }
  assert.equal(typeof require("../dist/cjs/adapters.js").fromAP2Mandate, "function");
});

// Signed by the live service; used to prove offline verification matches production.
async function liveFixture() {
  const base = "https://intentseal-khaki.vercel.app";
  const [intents, disputes, pk] = await Promise.all(
    ["/api/intents", "/api/disputes", "/api/public-key"].map(async (p) => (await fetch(base + p)).json()),
  );
  return { intents: intents.items, disputes: disputes.items, pk };
}

test("offline verification accepts every live receipt and evidence packet", async () => {
  const { intents, disputes, pk } = await liveFixture();
  assert.ok(intents.length > 0, "ledger should contain receipts");
  for (const item of intents) {
    const v = await verifyReceiptOffline(item.receipt, { publicKey: pk.publicKeyPem });
    assert.equal(v.signatureValid, true, item.receiptId);
    assert.equal(v.hashIntegrityValid, true, item.receiptId);
    assert.equal(v.publicKeyMatch, true, item.receiptId);
    assert.equal(await computeIntentHash(item.receipt.constraints), item.receipt.intentHash);
  }
  for (const d of disputes) {
    const v = await verifyEvidencePacketOffline(d.result.evidencePacket, { publicKey: pk.publicKey });
    assert.equal(v.signatureValid, true, d.disputeId);
  }
});

test("offline verification rejects tampered constraints, bad signatures and wrong keys", async () => {
  const { intents, pk } = await liveFixture();
  const receipt = intents[0].receipt;

  const tampered = structuredClone(receipt);
  tampered.constraints.maxPrice = tampered.constraints.maxPrice + 500;
  const t = await verifyReceiptOffline(tampered, { publicKey: pk.publicKey });
  assert.equal(t.valid, false);
  assert.equal(t.hashIntegrityValid, false);
  assert.equal(t.signatureValid, false);

  const badSig = { ...receipt, signature: Buffer.alloc(64).toString("base64") };
  const s = await verifyReceiptOffline(badSig);
  assert.equal(s.signatureValid, false);
  assert.equal(s.hashIntegrityValid, true);

  const { generateKeyPairSync } = await import("node:crypto");
  const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" });
  const k = await verifyReceiptOffline(receipt, { publicKey: other });
  assert.equal(k.publicKeyMatch, false);
  assert.equal(k.valid, false);

  const expired = await verifyReceiptOffline(receipt, { now: new Date(Date.parse(receipt.expiresAt) + 1000) });
  assert.equal(expired.expired, true);
  assert.equal(expired.valid, false);

  // Key order in the JSON must not matter.
  const reorder = (v) => Array.isArray(v) ? v.map(reorder) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().reverse().map((k) => [k, reorder(v[k])])) : v;
  const shuffled = reorder(receipt);
  assert.notDeepEqual(Object.keys(shuffled), Object.keys(receipt));
  assert.equal((await verifyReceiptOffline(shuffled)).signatureValid, true);
});

test("public key encodings and fingerprint agree", async () => {
  const { pk } = await liveFixture();
  assert.deepEqual(normalizePublicKey(pk.publicKey), normalizePublicKey(pk.publicKeyPem));
  assert.equal(await publicKeyFingerprint(pk.publicKey), pk.fingerprintSha256);
  assert.throws(() => normalizePublicKey(Buffer.alloc(5).toString("base64")));
});
