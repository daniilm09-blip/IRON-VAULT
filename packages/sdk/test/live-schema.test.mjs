import { test } from "node:test";
import assert from "node:assert/strict";
import { IntentSealClient, IntentSealError, verifyReceiptOffline } from "../dist/esm/index.js";

// Read-only checks against the deployed API. Nothing here seals, arbitrates or submits pilots.
const BASE = "https://intentseal-khaki.vercel.app";
const client = new IntentSealClient({ baseUrl: BASE });

const openapi = await client.getOpenApi();
const schemas = openapi.components.schemas;

test("live OpenAPI is 3.1 and exposes every endpoint the SDK calls", () => {
  assert.equal(openapi.openapi, "3.1.0");
  assert.equal(openapi.info.version, "1.0.0");
  // Public endpoints the SDK relies on. GET /api/pilots is admin-only and may or may not be listed publicly.
  const expected = {
    "/api/health": ["get"],
    "/api/public-key": ["get"],
    "/api/openapi.json": ["get"],
    "/api/intents/seal": ["post"],
    "/api/intents/import": ["post"],
    "/api/intents/verify": ["post"],
    "/api/intents": ["get"],
    "/api/intents/{receiptId}": ["get"],
    "/api/disputes/arbitrate": ["post"],
    "/api/disputes": ["get"],
    "/api/disputes/{disputeId}": ["get"],
    "/api/disputes/{disputeId}/evidence.pdf": ["get"],
    "/api/stats": ["get"],
  };
  for (const [path, methods] of Object.entries(expected)) {
    assert.ok(openapi.paths[path], `missing path ${path}`);
    for (const m of methods) assert.ok(openapi.paths[path][m], `missing ${m.toUpperCase()} ${path}`);
  }
  // Pilot submission stays public; the pilots path itself may be dropped from the public spec later.
  if (openapi.paths["/api/pilots"]) assert.ok(openapi.paths["/api/pilots"].post, "missing POST /api/pilots");
  const allowed = new Set([...Object.keys(expected), "/api/pilots"]);
  for (const path of Object.keys(openapi.paths)) assert.ok(allowed.has(path), `unexpected public path ${path}`);
});

test("live request schemas match the SDK mandate, checkout and pilot types", () => {
  const m = schemas.MandateConstraints;
  assert.deepEqual([...m.required].sort(), ["agentId", "currency", "maxPrice", "mustBeRefundable", "requiredSkuOrItem", "ttlMinutes", "userPrompt"]);
  assert.deepEqual(Object.keys(m.properties).sort(), ["agentId", "allowedDateRange", "allowedMerchants", "currency", "maxPrice", "mustBeRefundable", "requiredSkuOrItem", "ttlMinutes", "userPrompt"]);
  assert.equal(m.properties.currency.minLength, 3);
  assert.equal(m.properties.currency.maxLength, 3);
  assert.equal(m.properties.ttlMinutes.minimum, 1);
  assert.equal(m.properties.ttlMinutes.maximum, 43200);

  const c = schemas.CheckoutRecord;
  assert.deepEqual([...c.required].sort(), ["actualItem", "actualMerchant", "actualPrice", "currency", "isRefundable"]);
  assert.deepEqual(Object.keys(c.properties.merchantPageSignals.properties).sort(), ["chargedPrice", "detectedSku", "hiddenPromptInjectionText", "notes", "quotedPrice"]);

  const a = schemas.ArbitrateRequest;
  assert.deepEqual(a.required, ["checkout"]);
  assert.deepEqual(Object.keys(a.properties).sort(), ["checkout", "receipt", "receiptId"]);

  const p = schemas.PilotRequest;
  assert.deepEqual([...p.required].sort(), ["companyName", "monthlyVolume", "role", "workEmail"]);
  assert.deepEqual(p.properties.role.enum, ["AI_AGENT", "MERCHANT", "PAYMENT_PROCESSOR"]);
  assert.deepEqual(p.properties.monthlyVolume.enum, ["UNDER_10K", "FROM_10K_TO_100K", "FROM_100K_TO_1M", "OVER_1M"]);
});

test("live receipt schema and verdict enum match the SDK", () => {
  const r = schemas.IntentReceipt;
  assert.deepEqual([...r.required].sort(), ["algorithm", "constraints", "expiresAt", "intentHash", "issuedAt", "publicKey", "receiptId", "signature", "version"]);
  assert.equal(r.properties.version.const, "intentseal.v1");
  assert.equal(r.properties.algorithm.const, "Ed25519");
  assert.deepEqual(schemas.ArbitrationResult.properties.verdict.enum, ["AGENT_HALLUCINATION", "MERCHANT_DECEPTION", "USER_AUTHORIZED", "TAMPERED_RECEIPT"]);
  assert.deepEqual([...schemas.PublicKeyResponse.required].sort(), ["algorithm", "fingerprintSha256", "publicKey", "publicKeyPem"]);
  assert.equal(schemas.PublicKeyResponse.properties.algorithm.const, "Ed25519");
});

test("live public key is a 32-byte Ed25519 key whose PEM and fingerprint agree", async () => {
  const pk = await client.getPublicKey();
  assert.equal(pk.algorithm, "Ed25519");
  assert.equal(Buffer.from(pk.publicKey, "base64").length, 32);
  assert.match(pk.publicKeyPem, /^-----BEGIN PUBLIC KEY-----\n/);
  const der = Buffer.from(pk.publicKeyPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
  assert.equal(der.subarray(12).toString("base64"), pk.publicKey);
  assert.match(pk.fingerprintSha256, /^[0-9a-f]{64}$/);
  const health = await client.getHealth();
  assert.equal(health.ok, true);
});

test("server verify and offline verify agree on a live receipt and a tampered copy", async () => {
  const pk = await client.getPublicKey();
  const intents = await client.listIntents();
  const receipt = intents.find((i) => Date.parse(i.expiresAt) > Date.now())?.receipt;
  assert.ok(receipt, "need one unexpired receipt in the ledger");

  const server = await client.verify(receipt);
  const local = await verifyReceiptOffline(receipt, { publicKey: pk.publicKey });
  assert.equal(server.valid, true);
  for (const k of ["valid", "signatureValid", "hashIntegrityValid", "expired", "publicKeyMatch", "recomputedHash", "receiptId"]) {
    assert.equal(local[k], server[k], k);
  }

  const tampered = structuredClone(receipt);
  tampered.constraints.maxPrice = tampered.constraints.maxPrice + 500;
  const serverT = await client.verify(tampered);
  const localT = await verifyReceiptOffline(tampered, { publicKey: pk.publicKey });
  assert.equal(serverT.valid, false);
  assert.equal(localT.signatureValid, serverT.signatureValid);
  assert.equal(localT.hashIntegrityValid, serverT.hashIntegrityValid);
  assert.equal(localT.recomputedHash, serverT.recomputedHash);
});

test("live ledger disputes carry the documented liability mapping and valid receipts", async () => {
  const liability = {
    AGENT_HALLUCINATION: "AGENT_PLATFORM",
    MERCHANT_DECEPTION: "MERCHANT",
    USER_AUTHORIZED: "USER",
    TAMPERED_RECEIPT: "INVALID_CLAIM",
  };
  const disputes = await client.listDisputes();
  assert.ok(disputes.length > 0);
  for (const d of disputes) {
    assert.equal(d.liabilityParty, liability[d.verdict], d.disputeId);
    const full = await client.getDispute(d.disputeId);
    assert.equal(full.evidencePacket.verdict, d.verdict);
    assert.ok(Array.isArray(full.ruleDiffs) && full.ruleDiffs.length === 11);
  }
  const stats = await client.getStats();
  assert.equal(typeof stats.totalSealedIntents, "number");
  assert.equal(typeof stats.verdictCounts, "object");
});

test("live API validation errors are raised as IntentSealError (no records created)", async () => {
  await assert.rejects(
    () => client.verify(undefined),
    (e) => e instanceof IntentSealError && e.status === 400,
  );
  await assert.rejects(
    () => client.getIntent("rcp_does_not_exist"),
    (e) => e instanceof IntentSealError && e.status === 404,
  );
  await assert.rejects(
    () => client.arbitrate({ receiptId: "rcp_does_not_exist", checkout: { actualMerchant: "x", actualPrice: 1, currency: "USD", actualItem: "x", isRefundable: true } }),
    (e) => e instanceof IntentSealError && e.status === 404,
  );
});
