/**
 * IntentSeal Protocol v1.0 types.
 *
 * Field names, required flags and enums mirror the live OpenAPI 3.1 document at
 * https://intentseal-khaki.vercel.app/api/openapi.json.
 */

export const PROTOCOL_VERSION = "intentseal.v1" as const;
export const DEFAULT_BASE_URL = "https://intentseal-khaki.vercel.app";

export interface DateRange {
  /** RFC 3339 date-time. */
  start: string;
  /** RFC 3339 date-time. */
  end: string;
}

/** The user mandate that gets sealed. Body of POST /api/intents/seal. */
export interface MandateConstraints {
  userPrompt: string;
  agentId: string;
  maxPrice: number;
  /** ISO 4217, exactly 3 characters. */
  currency: string;
  allowedMerchants?: string[];
  requiredSkuOrItem: string;
  allowedDateRange?: DateRange;
  mustBeRefundable: boolean;
  /** Integer, 1..43200. expiresAt = issuedAt + ttlMinutes. */
  ttlMinutes: number;
}

/** Signed proof-of-intent receipt returned by POST /api/intents/seal (HTTP 201). */
export interface IntentReceipt {
  receiptId: string;
  version: typeof PROTOCOL_VERSION;
  algorithm: "Ed25519";
  issuedAt: string;
  expiresAt: string;
  constraints: MandateConstraints;
  /** Lowercase hex SHA-256 of the canonical constraints. */
  intentHash: string;
  /** Base64 raw 32-byte Ed25519 public key. */
  publicKey: string;
  /** Base64 64-byte Ed25519 signature over the canonical receipt without this field. */
  signature: string;
}

export interface MerchantPageSignals {
  hiddenPromptInjectionText?: string | null;
  quotedPrice?: number | null;
  chargedPrice?: number | null;
  detectedSku?: string | null;
  notes?: string | null;
}

/** What actually happened at checkout. */
export interface CheckoutRecord {
  actualMerchant: string;
  actualPrice: number;
  currency: string;
  actualItem: string;
  actualDateRange?: DateRange;
  isRefundable: boolean;
  merchantPageSignals?: MerchantPageSignals;
}

/**
 * Body of POST /api/disputes/arbitrate. Send either the full `receipt`
 * (works for receipts held outside the ledger) or a `receiptId` the ledger knows.
 */
export interface ArbitrateRequest {
  receiptId?: string;
  receipt?: IntentReceipt;
  checkout: CheckoutRecord;
}

export interface VerifyResult {
  valid: boolean;
  receiptId: string | null;
  signatureValid: boolean;
  hashIntegrityValid: boolean;
  expired: boolean;
  publicKeyMatch: boolean;
  reasons: string[];
  recomputedHash: string | null;
}

export type Verdict =
  | "AGENT_HALLUCINATION"
  | "MERCHANT_DECEPTION"
  | "USER_AUTHORIZED"
  | "TAMPERED_RECEIPT";

export type LiabilityParty = "AGENT_PLATFORM" | "MERCHANT" | "USER" | "INVALID_CLAIM";

export type RuleId =
  | "receipt_signature"
  | "receipt_hash"
  | "receipt_expiry"
  | "currency_match"
  | "price_cap"
  | "merchant_allowlist"
  | "sku_or_item"
  | "date_range"
  | "refundability"
  | "merchant_prompt_injection"
  | "quoted_vs_charged_price";

export interface RuleDiff {
  ruleId: RuleId | string;
  label: string;
  status: "PASS" | "FAIL" | string;
  expected: string;
  actual: string;
  detail: string;
}

export interface CryptographicAttestation {
  algorithm: "Ed25519";
  publicKey: string;
  intentHash: string;
  receiptSignatureValid: boolean;
  hashIntegrityValid: boolean;
  expired: boolean;
}

/** Signed dispute record. The signature covers the canonical packet without `signature`. */
export interface EvidencePacket {
  packetId: string;
  protocol: string;
  version: string;
  createdAt: string;
  disputeId: string;
  receiptId: string | null;
  verdict: Verdict;
  liabilityParty: LiabilityParty | string;
  recommendedAction: string;
  networkReasonCodeHint: string;
  receipt: IntentReceipt | null;
  checkout: CheckoutRecord;
  ruleDiffs: RuleDiff[];
  cryptographicAttestation: CryptographicAttestation;
  publicKey: string;
  signature: string;
}

/** Response of POST /api/disputes/arbitrate (HTTP 201). */
export interface ArbitrationResult {
  disputeId: string;
  receiptId: string | null;
  verdict: Verdict;
  liabilityParty: LiabilityParty | string;
  recommendedAction: string;
  ruleDiffs: RuleDiff[];
  evidencePacket: EvidencePacket;
  arbitrationMs: number;
  createdAt: string;
}

export interface PublicKeyResponse {
  algorithm: "Ed25519";
  /** Base64 raw 32-byte key. */
  publicKey: string;
  publicKeyPem: string;
  /** Lowercase hex SHA-256 of the raw 32-byte key. */
  fingerprintSha256: string;
}

export interface HealthResponse {
  ok: boolean;
  protocol: string;
  version: string;
}

export interface LedgerIntentSummary {
  receiptId: string;
  createdAt: string;
  expiresAt: string;
  intentHash: string;
  agentId: string;
  userPrompt: string;
  maxPrice: number;
  currency: string;
  requiredSkuOrItem: string;
  receipt: IntentReceipt;
}

export interface LedgerDisputeSummary {
  disputeId: string;
  receiptId: string | null;
  createdAt: string;
  verdict: Verdict;
  liabilityParty: string;
  recommendedAction: string;
  arbitrationMs: number;
  actualPrice: number | null;
  currency: string | null;
  result?: ArbitrationResult;
}

export interface ProtocolStats {
  totalSealedIntents: number;
  disputesArbitrated: number;
  fraudHallucinationPreventedUsd: number;
  avgArbitrationTimeMs: number;
  verdictCounts: Partial<Record<Verdict, number>>;
}

export type PilotRole = "AI_AGENT" | "MERCHANT" | "PAYMENT_PROCESSOR";
export type PilotMonthlyVolume = "UNDER_10K" | "FROM_10K_TO_100K" | "FROM_100K_TO_1M" | "OVER_1M";

export interface PilotRequest {
  companyName: string;
  workEmail: string;
  role: PilotRole;
  monthlyVolume: PilotMonthlyVolume;
}

export interface PilotRecord extends PilotRequest {
  pilotId: string;
  createdAt: string;
  status: "received";
}

export interface ErrorResponse {
  error: string;
  details?: string[];
  receiptId?: string;
}
