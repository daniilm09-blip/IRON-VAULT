// End-to-end test: spawns dist/cli.js over stdio and drives it with raw MCP JSON-RPC 2.0.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.join(here, "..", "dist", "cli.js");
const BASE = process.env.INTENTSEAL_BASE_URL || "https://intentseal-khaki.vercel.app";

let child;
let nextId = 1;
const pending = new Map();
const stray = [];

function send(msg) {
  child.stdin.write(JSON.stringify(msg) + "\n");
}

function request(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error("timeout waiting for " + method));
    }, 30000);
    pending.set(id, (m) => {
      clearTimeout(timer);
      resolve(m);
    });
    send({ jsonrpc: "2.0", id, method, params });
  });
}

async function callTool(name, args = {}) {
  const res = await request("tools/call", { name, arguments: args });
  assert.ok(!res.error, name + " JSON-RPC error: " + JSON.stringify(res.error));
  const result = res.result;
  const text = result.content?.find((c) => c.type === "text")?.text;
  const data = result.structuredContent ?? JSON.parse(text);
  // Text content and structuredContent must agree.
  assert.deepEqual(JSON.parse(text), data, name + ": text content differs from structuredContent");
  return { result, data };
}

before(async () => {
  child = spawn(process.execPath, [cli], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, INTENTSEAL_BASE_URL: BASE },
  });
  child.stderr.on("data", (d) => process.stderr.write("[server] " + d));
  const rl = createInterface({ input: child.stdout });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (msg.id !== undefined && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    } else {
      stray.push(msg);
    }
  });
});

after(() => {
  child?.kill();
});

const state = {};

test("initialize handshake", async () => {
  const res = await request("initialize", {
    protocolVersion: "2024-11-05",
    capabilities: {},
    clientInfo: { name: "intentseal-mcp-e2e", version: "1.0.0" },
  });
  assert.equal(res.jsonrpc, "2.0");
  assert.equal(res.result.protocolVersion, "2024-11-05");
  assert.equal(res.result.serverInfo.name, "intentseal-mcp");
  assert.equal(res.result.serverInfo.version, "1.0.0");
  assert.ok(res.result.capabilities.tools, "server advertises tools capability");
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
});

test("tools/list exposes the 5 tools with JSON schemas", async () => {
  const res = await request("tools/list");
  const tools = res.result.tools;
  const names = tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["arbitrate_dispute", "get_protocol_info", "seal_intent", "translate_protocol_mandate", "verify_receipt_offline"]);
  for (const t of tools) {
    assert.equal(t.inputSchema.type, "object", t.name + " schema is an object");
    assert.ok(t.description && t.description.length > 40, t.name + " has a description");
  }
  const seal = tools.find((t) => t.name === "seal_intent");
  for (const f of ["userPrompt", "agentId", "maxPrice", "currency", "requiredSkuOrItem", "mustBeRefundable", "ttlMinutes"]) {
    assert.ok(seal.inputSchema.required.includes(f), "seal_intent requires " + f);
  }
});

test("ping", async () => {
  const res = await request("ping");
  assert.deepEqual(res.result, {});
});

test("get_protocol_info returns live health and public key", async () => {
  const { result, data } = await callTool("get_protocol_info");
  assert.ok(!result.isError, JSON.stringify(data));
  assert.equal(data.baseUrl, BASE);
  assert.equal(data.health.ok, true);
  assert.equal(data.health.protocol, "IntentSeal");
  assert.equal(data.publicKey.algorithm, "Ed25519");
  assert.match(data.publicKey.fingerprintSha256, /^[0-9a-f]{64}$/);
  state.publicKey = data.publicKey;
  console.log("get_protocol_info:", JSON.stringify({ health: data.health, fingerprint: data.publicKey.fingerprintSha256 }));
});

test("seal_intent returns a signed receipt", async () => {
  const { result, data } = await callTool("seal_intent", {
    userPrompt: "Buy ANC headphones under $300 from SoundStore, refundable",
    agentId: "mcp-e2e-agent",
    maxPrice: 300,
    currency: "USD",
    requiredSkuOrItem: "AETHER-ANC-BLK",
    allowedMerchants: ["SoundStore"],
    mustBeRefundable: true,
    ttlMinutes: 60,
  });
  assert.ok(!result.isError, JSON.stringify(data));
  assert.match(data.receiptId, /^rcp_/);
  assert.match(data.commitmentHash, /^[0-9a-f]{64}$/);
  assert.equal(Buffer.from(data.signature, "base64").length, 64);
  assert.equal(data.keyId, state.publicKey.fingerprintSha256);
  assert.ok(!Number.isNaN(Date.parse(data.sealedAt)));
  assert.equal(data.receipt.intentHash, data.commitmentHash);
  assert.deepEqual(data.receipt.constraints.allowedMerchants, ["SoundStore"]);
  state.receipt = data.receipt;
  state.receiptId = data.receiptId;
  console.log("seal_intent:", JSON.stringify({ receiptId: data.receiptId, commitmentHash: data.commitmentHash, keyId: data.keyId, sealedAt: data.sealedAt }));
});

test("seal_intent rejects invalid input", async () => {
  const res = await request("tools/call", { name: "seal_intent", arguments: { userPrompt: "x", currency: "US" } });
  assert.ok(res.error || res.result?.isError, "invalid args produce an error");
});

test("verify_receipt_offline verifies the real Ed25519 signature and SHA-256 commitment", async () => {
  const { data } = await callTool("verify_receipt_offline", { receipt: state.receipt });
  assert.equal(data.valid, true, JSON.stringify(data));
  assert.equal(data.verifiedLocally, true);
  assert.equal(data.signatureValid, true);
  assert.equal(data.commitmentValid, true);
  assert.equal(data.publicKeyMatch, true);
  assert.equal(data.trustedKeySource, "server");
  assert.equal(data.recomputedCommitment, state.receipt.intentHash);

  // Caller-provided PEM
  const pem = await callTool("verify_receipt_offline", { receipt: state.receipt, publicKey: state.publicKey.publicKeyPem });
  assert.equal(pem.data.valid, true);
  assert.equal(pem.data.trustedKeySource, "caller");

  // Caller-provided JWK
  const x = Buffer.from(state.publicKey.publicKey, "base64").toString("base64url");
  const jwk = await callTool("verify_receipt_offline", { receipt: state.receipt, publicKey: { kty: "OKP", crv: "Ed25519", x } });
  assert.equal(jwk.data.valid, true);
  assert.equal(jwk.data.publicKeyMatch, true);
  console.log("verify_receipt_offline:", JSON.stringify({ valid: data.valid, signatureValid: data.signatureValid, commitmentValid: data.commitmentValid, publicKeyMatch: data.publicKeyMatch }));
});

test("verify_receipt_offline detects a tampered receipt", async () => {
  const tampered = structuredClone(state.receipt);
  tampered.constraints.maxPrice = 9999;
  const { data } = await callTool("verify_receipt_offline", { receipt: tampered });
  assert.equal(data.valid, false);
  assert.equal(data.commitmentValid, false);
  assert.equal(data.signatureValid, false);

  const wrongKey = await callTool("verify_receipt_offline", {
    receipt: state.receipt,
    publicKey: Buffer.alloc(32, 7).toString("base64"),
  });
  assert.equal(wrongKey.data.valid, false);
  assert.equal(wrongKey.data.publicKeyMatch, false);
});

const checkout = (over = {}) => ({
  actualMerchant: "SoundStore",
  actualPrice: 250,
  currency: "USD",
  actualItem: "AETHER-ANC-BLK",
  isRefundable: true,
  ...over,
});

test("arbitrate_dispute: matching checkout -> USER_LIABLE", async () => {
  const { data } = await callTool("arbitrate_dispute", { receiptId: state.receiptId, checkout: checkout() });
  assert.equal(data.liabilityVerdict, "USER_LIABLE", JSON.stringify(data));
  assert.equal(data.protocolVerdict, "USER_AUTHORIZED");
  assert.deepEqual(data.triggeredRuleIds, []);
  assert.equal(data.evidencePacketLocallyVerified, true);
  state.evidence = data.evidencePacket;
  console.log("arbitrate ok:", data.protocolVerdict, "->", data.liabilityVerdict);
});

test("arbitrate_dispute: price above cap -> AGENT_OPERATOR_LIABLE", async () => {
  const { data } = await callTool("arbitrate_dispute", { receipt: state.receipt, checkout: checkout({ actualPrice: 450 }) });
  assert.equal(data.liabilityVerdict, "AGENT_OPERATOR_LIABLE", JSON.stringify(data));
  assert.equal(data.protocolVerdict, "AGENT_HALLUCINATION");
  assert.ok(data.triggeredRuleIds.includes("price_cap"));
  assert.equal(data.evidencePacketLocallyVerified, true);
  console.log("arbitrate overprice:", data.protocolVerdict, "->", data.liabilityVerdict, data.triggeredRuleIds);
});

test("arbitrate_dispute: merchant charged more than quoted -> MERCHANT_LIABLE", async () => {
  const { data } = await callTool("arbitrate_dispute", {
    receipt: state.receipt,
    checkout: checkout({ actualPrice: 450, merchantPageSignals: { quotedPrice: 250, chargedPrice: 450 } }),
  });
  assert.equal(data.liabilityVerdict, "MERCHANT_LIABLE", JSON.stringify(data));
  assert.equal(data.protocolVerdict, "MERCHANT_DECEPTION");
  assert.ok(data.triggeredRuleIds.includes("quoted_vs_charged_price"));
  console.log("arbitrate merchant:", data.protocolVerdict, "->", data.liabilityVerdict, data.triggeredRuleIds);
});

test("arbitrate_dispute: tampered receipt -> INSUFFICIENT_EVIDENCE", async () => {
  const tampered = structuredClone(state.receipt);
  tampered.constraints.maxPrice = 9999;
  const { data } = await callTool("arbitrate_dispute", { receipt: tampered, checkout: checkout() });
  assert.equal(data.liabilityVerdict, "INSUFFICIENT_EVIDENCE", JSON.stringify(data));
  assert.equal(data.protocolVerdict, "TAMPERED_RECEIPT");
  console.log("arbitrate tampered:", data.protocolVerdict, "->", data.liabilityVerdict, data.triggeredRuleIds);
});

test("verify_receipt_offline also verifies the signed evidence packet", async () => {
  const { data } = await callTool("verify_receipt_offline", { evidencePacket: state.evidence });
  assert.equal(data.valid, true, JSON.stringify(data));
  assert.equal(data.evidencePacket.signatureValid, true);
});

test("arbitrate_dispute: unknown receiptId is an error result", async () => {
  const { result, data } = await callTool("arbitrate_dispute", { receiptId: "rcp_does_not_exist", checkout: checkout() });
  assert.equal(result.isError, true);
  assert.equal(data.status, 404);
});

const future = (mins) => new Date(Date.now() + mins * 60000).toISOString();

test("translate_protocol_mandate: Google AP2 -> normalized intent, then sealed", async () => {
  const { data } = await callTool("translate_protocol_mandate", {
    protocol: "ap2",
    mandate: {
      intent: {
        user_cart_confirmation_required: true,
        natural_language_description: "Book a refundable hotel in New York, max 400 USD.",
        merchants: ["Harborlight Hotels", "Northline Suites"],
        skus: ["HTL-NYC-REF-0512"],
        requires_refundability: true,
        intent_expiry: future(120),
      },
      cart: {
        contents: {
          id: "cart_1",
          merchant_name: "Harborlight Hotels",
          payment_request: { details: { total: { label: "Total", amount: { currency: "usd", value: 400 } } } },
        },
      },
      agentId: "agent.travel.helix",
    },
    seal: true,
  });
  assert.equal(data.sourceProtocol, "ap2");
  assert.equal(data.intent.maxPrice, 400);
  assert.equal(data.intent.currency, "USD");
  assert.equal(data.intent.requiredSkuOrItem, "HTL-NYC-REF-0512");
  assert.deepEqual(data.intent.allowedMerchants, ["Harborlight Hotels", "Northline Suites"]);
  assert.equal(data.sealed, true);
  assert.match(data.receiptId, /^rcp_/);
  const v = await callTool("verify_receipt_offline", { receipt: data.receipt });
  assert.equal(v.data.valid, true);
  console.log("translate ap2:", JSON.stringify({ intent: data.intent, receiptId: data.receiptId }));
});

test("translate_protocol_mandate: Skyfire KYA-PAY JWT (auto-detected)", async () => {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const claims = {
    iss: "https://api.skyfire.xyz",
    sub: "agent-uuid-1",
    exp: Math.floor(Date.now() / 1000) + 45 * 60,
    sdm: "aether-audio.example",
    hid: { email: "buyer@example.com" },
    aid: { id: "agent-uuid-1", name: "Shopping agent" },
    amt: "280",
    cur: "USD",
  };
  const token = enc({ alg: "ES256", typ: "kya-pay+jwt" }) + "." + enc(claims) + ".sig";
  const { data } = await callTool("translate_protocol_mandate", {
    mandate: token,
    context: { userPrompt: "Buy ANC headphones", requiredSkuOrItem: "AETHER-ANC-BLK", mustBeRefundable: true },
  });
  assert.equal(data.sourceProtocol, "skyfire");
  assert.equal(data.intent.agentId, "agent-uuid-1");
  assert.equal(data.intent.maxPrice, 280);
  assert.equal(data.intent.ttlMinutes, 45);
  assert.deepEqual(data.intent.allowedMerchants, ["aether-audio.example"]);
  assert.equal(data.sealed, false);
  console.log("translate skyfire:", JSON.stringify(data.intent));
});

test("translate_protocol_mandate: Mastercard Verifiable Intent (auto-detected)", async () => {
  const { data } = await callTool("translate_protocol_mandate", {
    mandate: {
      checkout_mandate: {
        vct: "mandate.checkout.open.1",
        exp: Math.floor(Date.now() / 1000) + 24 * 3600,
        prompt_summary: "Buy wireless headphones under $300 from approved merchants",
        constraints: [
          { type: "mandate.checkout.allowed_merchants", allowed: [{ name: "SoundStore" }, { "...": "undisclosed-hash" }] },
          { type: "mandate.checkout.line_items", items: [{ id: "line-1", acceptable_items: [{ id: "HP-ANC-BLK" }], quantity: 1 }] },
        ],
      },
      payment_mandate: {
        vct: "mandate.payment.open.1",
        constraints: [{ type: "mandate.payment.amount_range", currency: "USD", max: 30000 }],
      },
    },
    context: { agentId: "agent.vi.1", mustBeRefundable: true },
  });
  assert.equal(data.sourceProtocol, "verifiable_intent");
  assert.equal(data.intent.maxPrice, 300);
  assert.equal(data.intent.requiredSkuOrItem, "HP-ANC-BLK");
  assert.deepEqual(data.intent.allowedMerchants, ["SoundStore"]);
  assert.equal(data.intent.ttlMinutes, 1440);
  console.log("translate vi:", JSON.stringify(data.intent));
});

test("translate_protocol_mandate reports missing fields", async () => {
  const { result, data } = await callTool("translate_protocol_mandate", {
    protocol: "ap2",
    mandate: { natural_language_description: "Buy something" },
  });
  assert.equal(result.isError, true);
  assert.ok(data.missing.includes("maxPrice"));
});

test("unknown method returns JSON-RPC error; no stray output on stdout", async () => {
  const res = await request("does/not/exist");
  assert.equal(res.error.code, -32601);
  assert.equal(stray.length, 0, "unexpected stdout messages: " + JSON.stringify(stray));
});
