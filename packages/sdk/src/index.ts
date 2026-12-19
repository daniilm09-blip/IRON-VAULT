/**
 * IntentSeal TypeScript SDK.
 * https://intentseal-khaki.vercel.app
 */

import { DEFAULT_BASE_URL } from "./types.js";
import type {
  ArbitrateRequest,
  ArbitrationResult,
  CheckoutRecord,
  ErrorResponse,
  HealthResponse,
  IntentReceipt,
  LedgerDisputeSummary,
  LedgerIntentSummary,
  MandateConstraints,
  PilotRecord,
  PilotRequest,
  ProtocolStats,
  PublicKeyResponse,
  VerifyResult,
} from "./types.js";

export * from "./types.js";
export {
  canonicalize,
  computeIntentHash,
  sha256Hex,
  publicKeyFingerprint,
  normalizePublicKey,
  verifyEd25519,
  verifyReceiptOffline,
  verifyEvidencePacketOffline,
  base64ToBytes,
  bytesToBase64,
} from "./crypto.js";
export type { OfflineVerifyOptions, OfflineVerifyResult, EvidencePacketVerifyResult } from "./crypto.js";
export * from "./adapters.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface IntentSealClientOptions {
  /** Defaults to https://intentseal-khaki.vercel.app */
  baseUrl?: string;
  /** Custom fetch implementation. Defaults to globalThis.fetch. */
  fetch?: FetchLike;
  /** Extra headers sent with every request. */
  headers?: Record<string, string>;
  /** Per-request timeout in milliseconds. Default 15000. Set 0 to disable. */
  timeoutMs?: number;
}

/** Thrown for any non-2xx API response, and for network or timeout failures (status 0). */
export class IntentSealError extends Error {
  readonly status: number;
  readonly details: string[];
  readonly body: unknown;

  constructor(message: string, status: number, body?: unknown) {
    super(message);
    this.name = "IntentSealError";
    this.status = status;
    this.body = body;
    const details = (body as ErrorResponse | undefined)?.details;
    this.details = Array.isArray(details) ? details : [];
  }
}

export interface ArbitrateById {
  receiptId: string;
  checkout: CheckoutRecord;
}
export interface ArbitrateByReceipt {
  receipt: IntentReceipt;
  checkout: CheckoutRecord;
}

export class IntentSealClient {
  readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;

  constructor(options: IntentSealClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    const f = options.fetch ?? (globalThis.fetch as FetchLike | undefined);
    if (!f) throw new Error("fetch is not available; pass options.fetch (Node 18+ has global fetch).");
    this.fetchImpl = f;
    this.headers = { ...(options.headers ?? {}) };
    this.timeoutMs = options.timeoutMs ?? 15000;
  }

  /** GET /api/health */
  getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>("GET", "/api/health");
  }

  /** GET /api/public-key */
  getPublicKey(): Promise<PublicKeyResponse> {
    return this.request<PublicKeyResponse>("GET", "/api/public-key");
  }

  /** GET /api/openapi.json */
  getOpenApi(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("GET", "/api/openapi.json");
  }

  /** POST /api/intents/seal. Returns the signed receipt (HTTP 201). */
  seal(mandate: MandateConstraints): Promise<IntentReceipt> {
    return this.request<IntentReceipt>("POST", "/api/intents/seal", mandate);
  }

  /** POST /api/intents/verify. Server-side check of hash, signature, key and TTL. */
  verify(receipt: IntentReceipt | Record<string, unknown>): Promise<VerifyResult> {
    return this.request<VerifyResult>("POST", "/api/intents/verify", { receipt });
  }

  /**
   * POST /api/disputes/arbitrate. Pass { receipt, checkout } or { receiptId, checkout }.
   * Returns the verdict, liable party, rule diffs and signed evidence packet (HTTP 201).
   */
  arbitrate(input: ArbitrateRequest | ArbitrateById | ArbitrateByReceipt): Promise<ArbitrationResult> {
    if (!input || typeof input !== "object" || !input.checkout) {
      return Promise.reject(new IntentSealError("arbitrate() requires a checkout record", 0));
    }
    if (!("receipt" in input && input.receipt) && !("receiptId" in input && input.receiptId)) {
      return Promise.reject(new IntentSealError("arbitrate() requires receipt or receiptId", 0));
    }
    return this.request<ArbitrationResult>("POST", "/api/disputes/arbitrate", input);
  }

  /** GET /api/stats */
  getStats(): Promise<ProtocolStats> {
    return this.request<ProtocolStats>("GET", "/api/stats");
  }

  /** POST /api/pilots. Request a design-partner pilot (HTTP 201). */
  submitPilot(pilot: PilotRequest): Promise<PilotRecord> {
    return this.request<PilotRecord>("POST", "/api/pilots", pilot);
  }

  /** GET /api/intents */
  async listIntents(): Promise<LedgerIntentSummary[]> {
    return (await this.request<{ items: LedgerIntentSummary[] }>("GET", "/api/intents")).items ?? [];
  }

  /** GET /api/intents/{receiptId} */
  getIntent(receiptId: string): Promise<IntentReceipt> {
    return this.request<IntentReceipt>("GET", `/api/intents/${encodeURIComponent(receiptId)}`);
  }

  /** GET /api/disputes */
  async listDisputes(): Promise<LedgerDisputeSummary[]> {
    return (await this.request<{ items: LedgerDisputeSummary[] }>("GET", "/api/disputes")).items ?? [];
  }

  /** GET /api/disputes/{disputeId} */
  getDispute(disputeId: string): Promise<ArbitrationResult> {
    return this.request<ArbitrationResult>("GET", `/api/disputes/${encodeURIComponent(disputeId)}`);
  }

  private async request<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const controller = typeof AbortController !== "undefined" && this.timeoutMs > 0 ? new AbortController() : undefined;
    const timer = controller ? setTimeout(() => controller.abort(), this.timeoutMs) : undefined;
    let res: Response;
    try {
      res = await this.fetchImpl(this.baseUrl + path, {
        method,
        headers: {
          accept: "application/json",
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...this.headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller?.signal,
      });
    } catch (err) {
      const aborted = (err as { name?: string })?.name === "AbortError";
      throw new IntentSealError(
        aborted ? `IntentSeal request timed out after ${this.timeoutMs} ms: ${method} ${path}` : `IntentSeal request failed: ${method} ${path}: ${(err as Error)?.message ?? String(err)}`,
        0,
      );
    } finally {
      if (timer) clearTimeout(timer);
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
      const apiMessage = (data as ErrorResponse | undefined)?.error;
      const details = (data as ErrorResponse | undefined)?.details;
      const suffix = Array.isArray(details) && details.length ? `: ${details.join("; ")}` : "";
      throw new IntentSealError(`${apiMessage ?? res.statusText ?? "Request failed"} (HTTP ${res.status})${suffix}`, res.status, data);
    }
    return data as T;
  }
}

export default IntentSealClient;
