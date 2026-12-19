#!/usr/bin/env node
/**
 * IntentSeal MCP server (stdio, JSON-RPC 2.0).
 *
 * Tools: seal_intent, verify_receipt_offline, arbitrate_dispute,
 *        translate_protocol_mandate, get_protocol_info.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

import {
  AdapterError,
  DEFAULT_BASE_URL,
  fromAP2Mandate,
  fromSkyfireKYA,
  fromVerifiableIntent,
  normalizePublicKey,
  publicKeyFingerprint,
  bytesToBase64,
  verifyEvidencePacketOffline,
  verifyReceiptOffline,
} from "./sdk/index.js";
import type {
  AdapterContext,
  AdapterResult,
  IntentReceipt,
  MandateConstraints,
  PublicKeyResponse,
} from "./sdk/index.js";

export const SERVER_NAME = "intentseal-mcp";
export const SERVER_VERSION = "1.0.0";

export interface IntentSealMcpOptions {
  /** IntentSeal node base URL. Defaults to INTENTSEAL_BASE_URL or https://intentseal-khaki.vercel.app. */
  baseUrl?: string;
  /** Per-request timeout in ms. Default 15000. */
  timeoutMs?: number;
}

export function resolveBaseUrl(explicit?: string): string {
  const raw = explicit ?? process.env.INTENTSEAL_BASE_URL ?? DEFAULT_BASE_URL;
  return raw.replace(/\/+$/, "");
}

class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly body?: unknown) {
    super(message);
    this.name = "ApiError";
  }
}

async function api<T>(baseUrl: string, method: "GET" | "POST", path: string, body?: unknown, timeoutMs = 15000): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res: Response;
  try {
    res = await fetch(baseUrl + path, {
      method,
      headers: {
        accept: "application/json",
        "user-agent": SERVER_NAME + "/" + SERVER_VERSION,
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch (err) {
    const aborted = (err as { name?: string })?.name === "AbortError";
    throw new ApiError(
      aborted
        ? "IntentSeal request timed out after " + timeoutMs + " ms: " + method + " " + path
        : "IntentSeal request failed: " + method + " " + path + ": " + ((err as Error)?.message ?? String(err)),
      0,
    );
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const e = data as { error?: string; details?: string[] } | undefined;
    const suffix = Array.isArray(e?.details) && e.details.length ? ": " + e.details.join("; ") : "";
    throw new ApiError((e?.error ?? res.statusText ?? "Request failed") + " (HTTP " + res.status + ")" + suffix, res.status, data);
  }
  return data as T;
}

/* ------------------------------------------------------------------ */
/* Public key handling                                                 */
/* ------------------------------------------------------------------ */

function b64urlToB64(s: string): string {
  return s.replace(/-/g, "+").replace(/_/g, "/");
}

/** Accept a PEM string, base64 raw/SPKI string, or an OKP/Ed25519 JWK object; return base64 raw 32-byte key. */
export function coercePublicKey(key: unknown): string {
  if (typeof key === "string" && key.trim() !== "") {
    const trimmed = key.trim();
    if (trimmed.startsWith("{")) {
      try {
        return coercePublicKey(JSON.parse(trimmed));
      } catch {
        /* fall through to treat as key string */
      }
    }
    return bytesToBase64(normalizePublicKey(trimmed));
  }
  if (key && typeof key === "object") {
    const jwk = key as { kty?: string; crv?: string; x?: string };
    if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
      return bytesToBase64(normalizePublicKey(b64urlToB64(jwk.x)));
    }
    const obj = key as { publicKey?: unknown; publicKeyPem?: unknown };
    if (typeof obj.publicKey === "string") return coercePublicKey(obj.publicKey);
    if (typeof obj.publicKeyPem === "string") return coercePublicKey(obj.publicKeyPem);
  }
  throw new Error("publicKey must be a PEM string, a base64 raw/SPKI key, an Ed25519 JWK ({kty:'OKP',crv:'Ed25519',x}), or a /api/public-key response.");
}

/* ------------------------------------------------------------------ */
/* Liability mapping                                                   */
/* ------------------------------------------------------------------ */

export type LiabilityVerdict = "MERCHANT_LIABLE" | "AGENT_OPERATOR_LIABLE" | "USER_LIABLE" | "INSUFFICIENT_EVIDENCE";

const LIABILITY_MAP: Record<string, LiabilityVerdict> = {
  MERCHANT_DECEPTION: "MERCHANT_LIABLE",
  AGENT_HALLUCINATION: "AGENT_OPERATOR_LIABLE",
  USER_AUTHORIZED: "USER_LIABLE",
  TAMPERED_RECEIPT: "INSUFFICIENT_EVIDENCE",
};

/* ------------------------------------------------------------------ */
/* Schemas                                                             */
/* ------------------------------------------------------------------ */

const dateRange = z
  .object({
    start: z.string().describe("RFC 3339 start date-time."),
    end: z.string().describe("RFC 3339 end date-time."),
  })
  .describe("Allowed service/travel date window.");

const mandateShape = {
  userPrompt: z.string().min(1).describe("The user's original instruction, verbatim, e.g. 'Buy ANC headphones under $300'."),
  agentId: z.string().min(1).describe("Identifier of the AI agent that will execute the purchase."),
  maxPrice: z.number().nonnegative().describe("Maximum total price the user authorized, in major currency units."),
  currency: z.string().length(3).describe("ISO 4217 currency code, e.g. 'USD'."),
  requiredSkuOrItem: z.string().min(1).describe("SKU or item name the user asked for."),
  mustBeRefundable: z.boolean().describe("Whether the user requires a refundable purchase."),
  ttlMinutes: z.number().int().min(1).max(43200).describe("How long the sealed mandate stays valid, in minutes (1..43200)."),
  allowedMerchants: z.array(z.string()).optional().describe("Optional merchant allowlist. Omit to allow any merchant."),
  allowedDateRange: dateRange.optional(),
};

const receiptSchema = z
  .object({
    receiptId: z.string(),
    version: z.string(),
    algorithm: z.string(),
    issuedAt: z.string(),
    expiresAt: z.string(),
    constraints: z.record(z.string(), z.unknown()),
    intentHash: z.string(),
    publicKey: z.string(),
    signature: z.string(),
  })
  .passthrough()
  .describe("A full IntentSeal receipt as returned by seal_intent (receiptId, constraints, intentHash, publicKey, signature, ...).");

const publicKeyInput = z
  .union([
    z.string(),
    z.object({ kty: z.string().optional(), crv: z.string().optional(), x: z.string().optional() }).passthrough(),
  ])
  .optional()
  .describe("Trusted protocol key: PEM, base64 raw/SPKI, Ed25519 JWK, or a /api/public-key response. If omitted, the key is fetched from GET /api/public-key.");

const checkoutSchema = z
  .object({
    actualMerchant: z.string().describe("Merchant that was actually paid."),
    actualPrice: z.number().describe("Amount actually charged, in major currency units."),
    currency: z.string().describe("Currency actually charged (ISO 4217)."),
    actualItem: z.string().describe("SKU or item actually purchased."),
    isRefundable: z.boolean().describe("Whether the purchase is refundable."),
    actualDateRange: dateRange.optional(),
    merchantPageSignals: z
      .object({
        hiddenPromptInjectionText: z.string().nullable().optional().describe("Hidden instructions found on the merchant page, if any."),
        quotedPrice: z.number().nullable().optional().describe("Price shown to the agent before checkout."),
        chargedPrice: z.number().nullable().optional().describe("Price actually charged."),
        detectedSku: z.string().nullable().optional(),
        notes: z.string().nullable().optional(),
      })
      .optional()
      .describe("Optional evidence captured from the merchant page."),
  })
  .describe("What actually happened at checkout.");

const adapterContextSchema = z
  .object({
    userPrompt: z.string().optional(),
    agentId: z.string().optional(),
    maxPrice: z.number().optional(),
    currency: z.string().optional(),
    requiredSkuOrItem: z.string().optional(),
    allowedMerchants: z.array(z.string()).optional(),
    allowedDateRange: dateRange.optional(),
    mustBeRefundable: z.boolean().optional(),
    ttlMinutes: z.number().int().optional(),
    defaultTtlMinutes: z.number().int().optional(),
    now: z.string().optional().describe("Reference time (RFC 3339) for TTL derivation. Defaults to now."),
  })
  .optional()
  .describe("Fallback values for IntentSeal fields the source mandate does not carry.");

/* ------------------------------------------------------------------ */
/* Result helpers                                                      */
/* ------------------------------------------------------------------ */

type ToolResult = {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
};

function ok(data: Record<string, unknown>): ToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
  };
}

function fail(message: string, extra: Record<string, unknown> = {}): ToolResult {
  const data = { error: message, ...extra };
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    isError: true,
  };
}

function errMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function sealAliases(receipt: IntentReceipt, fingerprint: string | null) {
  return {
    receiptId: receipt.receiptId,
    commitmentHash: receipt.intentHash,
    signature: receipt.signature,
    keyId: fingerprint,
    sealedAt: receipt.issuedAt,
    expiresAt: receipt.expiresAt,
  };
}

/* ------------------------------------------------------------------ */
/* Server                                                              */
/* ------------------------------------------------------------------ */

export function createIntentSealServer(options: IntentSealMcpOptions = {}): McpServer {
  const baseUrl = resolveBaseUrl(options.baseUrl);
  const timeoutMs = options.timeoutMs ?? 15000;

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions:
        "IntentSeal seals a user's purchase intent (SHA-256 commitment + Ed25519 signature) before an AI agent pays, " +
        "verifies receipts offline, and arbitrates disputes between user, agent operator and merchant. " +
        "Typical flow: seal_intent (or translate_protocol_mandate with seal:true) -> agent pays -> arbitrate_dispute -> verify_receipt_offline.",
    },
  );

  const keyCache: { value?: PublicKeyResponse; at: number } = { at: 0 };
  async function getPublicKey(force = false): Promise<PublicKeyResponse> {
    if (!force && keyCache.value && Date.now() - keyCache.at < 5 * 60_000) return keyCache.value;
    const pk = await api<PublicKeyResponse>(baseUrl, "GET", "/api/public-key", undefined, timeoutMs);
    keyCache.value = pk;
    keyCache.at = Date.now();
    return pk;
  }

  async function fingerprintOf(receiptKey: string): Promise<string | null> {
    try {
      return await publicKeyFingerprint(bytesToBase64(normalizePublicKey(receiptKey)));
    } catch {
      return null;
    }
  }

  async function sealMandate(mandate: MandateConstraints) {
    const receipt = await api<IntentReceipt>(baseUrl, "POST", "/api/intents/seal", mandate, timeoutMs);
    const keyId = await fingerprintOf(receipt.publicKey);
    return { ...sealAliases(receipt, keyId), receipt };
  }

  /* ---------------- seal_intent ---------------- */
  server.registerTool(
    "seal_intent",
    {
      title: "Seal a user intent",
      description:
        "Seal a user's purchase/action intent with IntentSeal (POST /api/intents/seal). Call this BEFORE the agent pays. " +
        "Returns a signed cryptographic receipt: receiptId, commitmentHash (SHA-256 of the canonical mandate), signature (Ed25519), " +
        "keyId (SHA-256 fingerprint of the signing key), sealedAt, expiresAt, plus the full receipt object to keep for later verification or disputes.",
      inputSchema: mandateShape,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async (args) => {
      try {
        const mandate: MandateConstraints = {
          userPrompt: args.userPrompt,
          agentId: args.agentId,
          maxPrice: args.maxPrice,
          currency: args.currency.toUpperCase(),
          requiredSkuOrItem: args.requiredSkuOrItem,
          mustBeRefundable: args.mustBeRefundable,
          ttlMinutes: args.ttlMinutes,
        };
        if (args.allowedMerchants?.length) mandate.allowedMerchants = args.allowedMerchants;
        if (args.allowedDateRange) mandate.allowedDateRange = args.allowedDateRange;
        return ok(await sealMandate(mandate));
      } catch (err) {
        return fail(errMessage(err));
      }
    },
  );

  /* ---------------- verify_receipt_offline ---------------- */
  server.registerTool(
    "verify_receipt_offline",
    {
      title: "Verify a receipt offline",
      description:
        "Cryptographically verify an IntentSeal receipt locally with Web Crypto (crypto.subtle): recomputes the SHA-256 commitment over the " +
        "canonical constraints, checks the Ed25519 signature over the canonical receipt, checks expiry, and checks that the receipt was signed by the " +
        "trusted protocol key (caller-provided PEM/base64/JWK, otherwise fetched once from GET /api/public-key). Does NOT call the server's " +
        "verification endpoint, so the result does not depend on trusting the server's answer. Optionally also verifies a signed evidence packet.",
      inputSchema: {
        receipt: receiptSchema.optional().describe("The receipt to verify. Required unless only evidencePacket is supplied."),
        publicKey: publicKeyInput,
        allowUnpinnedKey: z
          .boolean()
          .optional()
          .describe("If true and no publicKey is given, skip fetching the protocol key and verify only against the key embedded in the receipt. Default false."),
        evidencePacket: z
          .record(z.string(), z.unknown())
          .optional()
          .describe("Optional signed evidence packet from arbitrate_dispute to verify as well."),
        now: z.string().optional().describe("Optional RFC 3339 evaluation time for the expiry check. Defaults to now."),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async (args) => {
      try {
        if (!args.receipt && !args.evidencePacket) return fail("Provide a receipt and/or an evidencePacket to verify.");

        let trustedKey: string | undefined;
        let keySource: "caller" | "server" | "none" = "none";
        if (args.publicKey !== undefined) {
          trustedKey = coercePublicKey(args.publicKey);
          keySource = "caller";
        } else if (!args.allowUnpinnedKey) {
          trustedKey = coercePublicKey((await getPublicKey()).publicKey);
          keySource = "server";
        }

        const out: Record<string, unknown> = {
          verifiedLocally: true,
          trustedKeySource: keySource,
          trustedKeyFingerprint: trustedKey ? await publicKeyFingerprint(trustedKey) : null,
        };

        if (args.receipt) {
          const r = await verifyReceiptOffline(args.receipt as Record<string, unknown>, {
            publicKey: trustedKey,
            now: args.now ? new Date(args.now) : undefined,
          });
          out.valid = r.valid;
          out.receiptId = r.receiptId;
          out.signatureValid = r.signatureValid;
          out.commitmentValid = r.hashIntegrityValid;
          out.hashIntegrityValid = r.hashIntegrityValid;
          out.expired = r.expired;
          out.publicKeyMatch = r.publicKeyMatch;
          out.recomputedCommitment = r.recomputedHash;
          out.reasons = r.reasons;
        }

        if (args.evidencePacket) {
          const e = await verifyEvidencePacketOffline(args.evidencePacket, { publicKey: trustedKey });
          out.evidencePacket = {
            signatureValid: e.signatureValid,
            receiptSignatureValid: e.receiptSignatureValid,
            receiptCommitmentValid: e.receiptHashValid,
            publicKeyMatch: e.publicKeyMatch,
            verdict: e.verdict,
          };
          if (!args.receipt) out.valid = e.signatureValid && e.receiptSignatureValid && e.receiptHashValid;
        }
        return ok(out);
      } catch (err) {
        return fail(errMessage(err));
      }
    },
  );

  /* ---------------- arbitrate_dispute ---------------- */
  server.registerTool(
    "arbitrate_dispute",
    {
      title: "Arbitrate a checkout dispute",
      description:
        "Run deterministic liability arbitration (POST /api/disputes/arbitrate): compares the sealed intent against what actually happened at checkout " +
        "and returns who pays. liabilityVerdict is one of MERCHANT_LIABLE | AGENT_OPERATOR_LIABLE | USER_LIABLE | INSUFFICIENT_EVIDENCE, mapped from the " +
        "protocol verdict (MERCHANT_DECEPTION, AGENT_HALLUCINATION, USER_AUTHORIZED, TAMPERED_RECEIPT). Also returns triggeredRuleIds (rules that failed), " +
        "the full ruleDiffs, and a signed evidencePacket for chargeback representment. Pass either the full receipt or a receiptId known to the ledger.",
      inputSchema: {
        receipt: receiptSchema.optional().describe("Full sealed receipt. Preferred: works even if the receipt is not in the ledger."),
        receiptId: z.string().optional().describe("receiptId of a previously sealed intent. Used when the full receipt is not supplied."),
        checkout: checkoutSchema,
        verifyEvidenceLocally: z
          .boolean()
          .optional()
          .describe("Verify the returned evidence packet signature locally against the protocol key. Default true."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async (args) => {
      try {
        if (!args.receipt && !args.receiptId) return fail("Provide receipt or receiptId.");
        const body: Record<string, unknown> = { checkout: args.checkout };
        if (args.receipt) body.receipt = args.receipt;
        else body.receiptId = args.receiptId;

        const result = await api<Record<string, any>>(baseUrl, "POST", "/api/disputes/arbitrate", body, timeoutMs);
        const ruleDiffs: Array<{ ruleId: string; status: string }> = Array.isArray(result.ruleDiffs) ? result.ruleDiffs : [];
        const liabilityVerdict = LIABILITY_MAP[String(result.verdict)] ?? "INSUFFICIENT_EVIDENCE";

        const out: Record<string, unknown> = {
          disputeId: result.disputeId,
          receiptId: result.receiptId,
          liabilityVerdict,
          protocolVerdict: result.verdict,
          liabilityParty: result.liabilityParty,
          recommendedAction: result.recommendedAction,
          triggeredRuleIds: ruleDiffs.filter((d) => d.status === "FAIL").map((d) => d.ruleId),
          ruleDiffs,
          evidencePacket: result.evidencePacket,
          arbitrationMs: result.arbitrationMs,
          createdAt: result.createdAt,
        };

        if (args.verifyEvidenceLocally !== false && result.evidencePacket) {
          const trusted = coercePublicKey((await getPublicKey()).publicKey);
          const e = await verifyEvidencePacketOffline(result.evidencePacket, { publicKey: trusted });
          out.evidencePacketLocallyVerified = e.signatureValid;
        }
        return ok(out);
      } catch (err) {
        return fail(errMessage(err), err instanceof ApiError ? { status: err.status } : {});
      }
    },
  );

  /* ---------------- translate_protocol_mandate ---------------- */
  server.registerTool(
    "translate_protocol_mandate",
    {
      title: "Translate an AP2 / Skyfire / Verifiable Intent mandate",
      description:
        "Convert a Google AP2 mandate (IntentMandate, optionally with CartMandate), a Mastercard Verifiable Intent SD-JWT payload " +
        "(decoded checkout/payment mandate claims), or a Skyfire KYA / KYA-PAY token (compact JWT or decoded claims) into a normalized " +
        "IntentSeal mandate. Use context for fields the source does not carry (e.g. agentId for AP2, userPrompt/requiredSkuOrItem for Skyfire KYA). " +
        "If seal is true, the normalized mandate is sealed immediately and the receipt is returned. Source signatures are not verified by this tool.",
      inputSchema: {
        protocol: z
          .enum(["ap2", "skyfire", "verifiable_intent", "auto"])
          .optional()
          .describe("Source protocol. Default 'auto' detects it from the mandate shape."),
        mandate: z
          .union([z.record(z.string(), z.unknown()), z.string()])
          .describe("The source mandate: JSON object, or a compact Skyfire JWT string."),
        context: adapterContextSchema,
        seal: z.boolean().optional().describe("If true, seal the normalized mandate and return the receipt. Default false."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async (args) => {
      try {
        const mandate = args.mandate;
        const protocol = args.protocol && args.protocol !== "auto" ? args.protocol : detectProtocol(mandate);
        const { now, ...restCtx } = args.context ?? {};
        const ctx: AdapterContext = { ...restCtx, ...(now ? { now: new Date(now) } : {}) };

        let result: AdapterResult;
        if (protocol === "ap2") result = fromAP2Mandate(mandate as Record<string, unknown>, ctx);
        else if (protocol === "skyfire") result = fromSkyfireKYA(mandate as any, ctx);
        else result = fromVerifiableIntent(mandate as Record<string, unknown>, ctx);

        const out: Record<string, unknown> = {
          sourceProtocol: protocol,
          intent: result.mandate,
          unmappedSourceFields: result.unmapped,
          fieldsFromContext: result.fromContext,
          sealed: false,
        };
        if (args.seal) {
          Object.assign(out, await sealMandate(result.mandate));
          out.sealed = true;
        }
        return ok(out);
      } catch (err) {
        if (err instanceof AdapterError) return fail(err.message, { missing: err.missing });
        return fail(errMessage(err));
      }
    },
  );

  /* ---------------- get_protocol_info ---------------- */
  server.registerTool(
    "get_protocol_info",
    {
      title: "Get IntentSeal node info",
      description:
        "Fetch live node status (GET /api/health) and the protocol Ed25519 public key (GET /api/public-key) from the configured IntentSeal node, " +
        "plus the MCP server version and the list of supported tools.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    async () => {
      try {
        const [health, publicKey] = await Promise.all([
          api<Record<string, unknown>>(baseUrl, "GET", "/api/health", undefined, timeoutMs),
          getPublicKey(true),
        ]);
        return ok({
          baseUrl,
          health,
          publicKey,
          mcpServer: { name: SERVER_NAME, version: SERVER_VERSION },
          tools: ["seal_intent", "verify_receipt_offline", "arbitrate_dispute", "translate_protocol_mandate", "get_protocol_info"],
        });
      } catch (err) {
        return fail(errMessage(err), { baseUrl });
      }
    },
  );

  return server;
}

export function detectProtocol(mandate: unknown): "ap2" | "skyfire" | "verifiable_intent" {
  if (typeof mandate === "string") return "skyfire";
  if (!mandate || typeof mandate !== "object") return "ap2";
  const m = mandate as Record<string, any>;
  if ("checkout_mandate" in m || "payment_mandate" in m || (typeof m.vct === "string" && m.vct.startsWith("mandate.")) || Array.isArray(m.mandates)) {
    return "verifiable_intent";
  }
  if (Array.isArray(m.constraints) && m.constraints.some((c: any) => typeof c?.type === "string" && c.type.startsWith("mandate."))) {
    return "verifiable_intent";
  }
  if ("token" in m || "claims" in m || "aid" in m || "sdm" in m || ("iss" in m && "sub" in m)) return "skyfire";
  return "ap2";
}

export async function runStdioServer(options: IntentSealMcpOptions = {}): Promise<void> {
  const server = createIntentSealServer(options);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
