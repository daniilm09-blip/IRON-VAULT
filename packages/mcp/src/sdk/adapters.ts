/**
 * Mandate adapters.
 *
 * Normalize Google AP2 mandates, Skyfire KYA / KYA-PAY tokens and Mastercard
 * Verifiable Intent credentials into an IntentSeal MandateConstraints object
 * that can be passed straight to IntentSealClient.seal().
 *
 * None of the three source formats carries every field IntentSeal requires, so
 * each adapter takes an optional context with fallbacks. Anything the adapter
 * could not source is reported in the thrown AdapterError.
 */

import type { DateRange, MandateConstraints } from "./types.js";

export interface AdapterContext {
  /** Used when the source mandate has no natural-language description. */
  userPrompt?: string;
  /** Used when the source mandate does not identify the agent. */
  agentId?: string;
  maxPrice?: number;
  currency?: string;
  requiredSkuOrItem?: string;
  allowedMerchants?: string[];
  allowedDateRange?: DateRange;
  mustBeRefundable?: boolean;
  /** Overrides the TTL derived from the source expiry. */
  ttlMinutes?: number;
  /** Reference time for TTL derivation. Defaults to now. */
  now?: Date | number;
  /** TTL used when the source has no expiry. Default 60. */
  defaultTtlMinutes?: number;
}

export interface AdapterResult {
  mandate: MandateConstraints;
  /** Source fields that had no IntentSeal equivalent and were dropped. */
  unmapped: string[];
  /** IntentSeal fields filled from the adapter context rather than the source. */
  fromContext: string[];
}

export class AdapterError extends Error {
  readonly missing: string[];
  constructor(source: string, missing: string[]) {
    super(`Cannot map ${source} to an IntentSeal mandate; missing: ${missing.join(", ")}. Pass them in the adapter context.`);
    this.name = "AdapterError";
    this.missing = missing;
  }
}

const MAX_TTL = 43200;

function isObj(v: unknown): v is Record<string, any> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() !== "" ? v : undefined;
}

function num(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v);
  return undefined;
}

function clampTtl(minutes: number): number {
  return Math.min(MAX_TTL, Math.max(1, Math.ceil(minutes)));
}

function nowMs(ctx: AdapterContext): number {
  return ctx.now === undefined ? Date.now() : new Date(ctx.now).getTime();
}

/** Minutes from `now` until an RFC 3339 timestamp or Unix seconds. */
function ttlUntil(expiry: unknown, ctx: AdapterContext): number | undefined {
  let ms: number | undefined;
  if (typeof expiry === "number") ms = expiry * 1000;
  else if (typeof expiry === "string") {
    const p = Date.parse(expiry);
    if (Number.isFinite(p)) ms = p;
  }
  if (ms === undefined) return undefined;
  return clampTtl((ms - nowMs(ctx)) / 60000);
}

interface Draft {
  userPrompt?: string;
  agentId?: string;
  maxPrice?: number;
  currency?: string;
  requiredSkuOrItem?: string;
  allowedMerchants?: string[];
  allowedDateRange?: DateRange;
  mustBeRefundable?: boolean;
  ttlMinutes?: number;
}

function finish(source: string, draft: Draft, ctx: AdapterContext, unmapped: string[]): AdapterResult {
  const fromContext: string[] = [];
  const pick = <K extends keyof Draft>(key: K): Draft[K] => {
    if (draft[key] !== undefined) return draft[key];
    const c = (ctx as Record<string, unknown>)[key] as Draft[K] | undefined;
    if (c !== undefined) fromContext.push(key);
    return c;
  };

  const out: Draft = {
    userPrompt: pick("userPrompt"),
    agentId: pick("agentId"),
    maxPrice: pick("maxPrice"),
    currency: pick("currency")?.toUpperCase(),
    requiredSkuOrItem: pick("requiredSkuOrItem"),
    allowedMerchants: pick("allowedMerchants"),
    allowedDateRange: pick("allowedDateRange"),
    mustBeRefundable: pick("mustBeRefundable"),
    ttlMinutes: ctx.ttlMinutes ?? draft.ttlMinutes ?? clampTtl(ctx.defaultTtlMinutes ?? 60),
  };
  if (ctx.ttlMinutes !== undefined || (draft.ttlMinutes === undefined)) fromContext.push("ttlMinutes");
  if (out.mustBeRefundable === undefined) {
    out.mustBeRefundable = false;
    fromContext.push("mustBeRefundable");
  }

  const missing: string[] = [];
  if (!out.userPrompt) missing.push("userPrompt");
  if (!out.agentId) missing.push("agentId");
  if (out.maxPrice === undefined) missing.push("maxPrice");
  if (!out.currency || out.currency.length !== 3) missing.push("currency");
  if (!out.requiredSkuOrItem) missing.push("requiredSkuOrItem");
  if (missing.length) throw new AdapterError(source, missing);

  const mandate: MandateConstraints = {
    userPrompt: out.userPrompt!,
    agentId: out.agentId!,
    maxPrice: out.maxPrice!,
    currency: out.currency!,
    requiredSkuOrItem: out.requiredSkuOrItem!,
    mustBeRefundable: out.mustBeRefundable!,
    ttlMinutes: clampTtl(out.ttlMinutes!),
  };
  if (out.allowedMerchants && out.allowedMerchants.length) mandate.allowedMerchants = [...out.allowedMerchants];
  if (out.allowedDateRange) mandate.allowedDateRange = { ...out.allowedDateRange };
  return { mandate, unmapped, fromContext };
}

/* ------------------------------------------------------------------------ */
/* Google AP2                                                                */
/* ------------------------------------------------------------------------ */

export interface AP2IntentMandate {
  natural_language_description?: string;
  merchants?: string[] | null;
  skus?: string[] | null;
  requires_refundability?: boolean;
  /** Alias seen in some AP2 drafts. */
  required_refundability?: boolean;
  intent_expiry?: string;
  user_cart_confirmation_required?: boolean;
  [key: string]: unknown;
}

export interface AP2CartMandate {
  contents: {
    id?: string;
    merchant_name?: string;
    cart_expiry?: string;
    payment_request?: {
      details?: {
        total?: { amount?: { currency?: string; value?: number | string } };
        display_items?: Array<{ label?: string; sku?: string }>;
      };
    };
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface AP2MandateInput {
  /** AP2 IntentMandate, or an object wrapping it under "ap2.mandates.IntentMandate". */
  intent?: AP2IntentMandate | Record<string, unknown>;
  /** Optional AP2 CartMandate; supplies merchant, total and currency. */
  cart?: AP2CartMandate | Record<string, unknown>;
  /** Agent identifier. AP2 mandates do not carry one. */
  agentId?: string;
}

function unwrapAP2<T>(v: unknown, key: string): T | undefined {
  if (!isObj(v)) return undefined;
  if (isObj(v[key])) return v[key] as T;
  return v as T;
}

/**
 * Map a Google AP2 IntentMandate (optionally with its CartMandate) to IntentSeal.
 *
 * - natural_language_description -> userPrompt
 * - merchants                    -> allowedMerchants
 * - skus[0]                      -> requiredSkuOrItem (extra SKUs are reported as unmapped)
 * - requires_refundability       -> mustBeRefundable
 * - intent_expiry                -> ttlMinutes
 * - cart merchant_name           -> allowedMerchants when the intent has none
 * - cart payment total           -> maxPrice and currency
 */
export function fromAP2Mandate(
  input: AP2MandateInput | AP2IntentMandate | Record<string, unknown>,
  ctx: AdapterContext = {},
): AdapterResult {
  const root = input as Record<string, unknown>;
  const hasEnvelope = isObj(root) && ("intent" in root || "cart" in root);
  const intent = hasEnvelope
    ? unwrapAP2<AP2IntentMandate>(root.intent, "ap2.mandates.IntentMandate")
    : unwrapAP2<AP2IntentMandate>(root, "ap2.mandates.IntentMandate");
  const cart = hasEnvelope ? unwrapAP2<AP2CartMandate>(root.cart, "ap2.mandates.CartMandate") : undefined;
  if (!intent && !cart) throw new AdapterError("AP2 mandate", ["intent"]);

  const unmapped: string[] = [];
  const draft: Draft = {};

  if (intent) {
    draft.userPrompt = str(intent.natural_language_description);
    if (Array.isArray(intent.merchants) && intent.merchants.length) {
      draft.allowedMerchants = intent.merchants.filter((m): m is string => typeof m === "string");
    }
    if (Array.isArray(intent.skus) && intent.skus.length) {
      draft.requiredSkuOrItem = str(intent.skus[0]);
      if (intent.skus.length > 1) unmapped.push(`skus[1..${intent.skus.length - 1}]`);
    }
    const refund = intent.requires_refundability ?? intent.required_refundability;
    if (typeof refund === "boolean") draft.mustBeRefundable = refund;
    draft.ttlMinutes = ttlUntil(intent.intent_expiry, ctx);
    if ("user_cart_confirmation_required" in intent) unmapped.push("user_cart_confirmation_required");
  }

  if (cart && isObj(cart.contents)) {
    const c = cart.contents;
    const merchant = str(c.merchant_name);
    if (merchant && !draft.allowedMerchants) draft.allowedMerchants = [merchant];
    const total = c.payment_request?.details?.total?.amount;
    if (total) {
      const v = num(total.value);
      if (v !== undefined && draft.maxPrice === undefined) draft.maxPrice = v;
      if (str(total.currency)) draft.currency = total.currency;
    }
    if (!draft.requiredSkuOrItem) {
      const item = c.payment_request?.details?.display_items?.find((d) => str(d?.sku));
      if (item) draft.requiredSkuOrItem = item.sku;
    }
    if (draft.ttlMinutes === undefined) draft.ttlMinutes = ttlUntil(c.cart_expiry, ctx);
  }

  if (hasEnvelope && str(root.agentId)) draft.agentId = root.agentId as string;
  return finish("AP2 mandate", draft, ctx, unmapped);
}

/* ------------------------------------------------------------------------ */
/* Skyfire KYA / KYA-PAY                                                     */
/* ------------------------------------------------------------------------ */

export interface SkyfireKYAClaims {
  iss?: string;
  sub?: string;
  aud?: string;
  iat?: number;
  exp?: number;
  jti?: string;
  /** Seller domain. */
  sdm?: string;
  /** Seller service id. */
  ssi?: string;
  hid?: Record<string, unknown>;
  apd?: { id?: string; name?: string; [k: string]: unknown };
  aid?: { id?: string; name?: string; [k: string]: unknown };
  scope?: string;
  /** KYA-PAY: amount in currency units, JSON string. */
  amt?: string | number;
  /** KYA-PAY: ISO 4217 currency. */
  cur?: string;
  spr?: string | number;
  [key: string]: unknown;
}

export interface SkyfireKYAInput extends SkyfireKYAClaims {
  /** Decoded claims, if you pass a wrapper instead of the claims object. */
  claims?: SkyfireKYAClaims;
  /** Compact JWT (kya+jwt / kya-pay+jwt). The payload is decoded but NOT signature-verified here. */
  token?: string;
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length < 2) throw new AdapterError("Skyfire KYA token", ["token (not a compact JWT)"]);
  const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

/**
 * Map Skyfire KYA / KYA-PAY token claims to IntentSeal.
 *
 * - aid.id (or sub)   -> agentId
 * - amt               -> maxPrice (KYA-PAY only; plain KYA tokens need ctx.maxPrice)
 * - cur               -> currency
 * - exp               -> ttlMinutes
 * - sdm               -> allowedMerchants
 *
 * KYA proves who the agent and its principal are; it does not carry the shopping
 * intent. userPrompt and requiredSkuOrItem normally come from the adapter context.
 * JWT signatures are not checked here; verify the token with Skyfire's JWKS first.
 */
export function fromSkyfireKYA(input: SkyfireKYAInput | string, ctx: AdapterContext = {}): AdapterResult {
  let claims: SkyfireKYAClaims;
  if (typeof input === "string") claims = decodeJwtPayload(input) as SkyfireKYAClaims;
  else if (isObj(input) && typeof input.token === "string") claims = decodeJwtPayload(input.token) as SkyfireKYAClaims;
  else if (isObj(input) && isObj(input.claims)) claims = input.claims as SkyfireKYAClaims;
  else if (isObj(input)) claims = input as SkyfireKYAClaims;
  else throw new AdapterError("Skyfire KYA token", ["claims"]);

  const unmapped: string[] = [];
  const draft: Draft = {};
  draft.agentId = str(claims.aid?.id) ?? str(claims.sub);
  const amt = num(claims.amt);
  if (amt !== undefined) draft.maxPrice = amt;
  draft.currency = str(claims.cur);
  draft.ttlMinutes = ttlUntil(claims.exp, ctx);
  const seller = str(claims.sdm);
  if (seller) draft.allowedMerchants = [seller];

  for (const k of ["hid", "apd", "scope", "aud", "ssi", "jti", "spr", "stp", "sti", "val", "mnr", "sps"]) {
    if (k in claims) unmapped.push(k);
  }
  return finish("Skyfire KYA token", draft, ctx, unmapped);
}

/* ------------------------------------------------------------------------ */
/* Mastercard Verifiable Intent                                              */
/* ------------------------------------------------------------------------ */

export interface VIConstraint {
  type: string;
  [key: string]: unknown;
}

export interface VerifiableIntentInput {
  vct?: string;
  constraints?: VIConstraint[];
  prompt_summary?: string;
  iat?: number;
  exp?: number;
  /** Agent identifier, if the caller knows it (VI binds the agent key in cnf). */
  agentId?: string;
  /** Checkout mandate (mandate.checkout.open.1). */
  checkout_mandate?: VerifiableIntentInput;
  /** Payment mandate (mandate.payment.open.1). */
  payment_mandate?: VerifiableIntentInput;
  [key: string]: unknown;
}

const MINOR_UNIT_DIGITS: Record<string, number> = {
  BHD: 3, IQD: 3, JOD: 3, KWD: 3, LYD: 3, OMR: 3, TND: 3,
  BIF: 0, CLP: 0, DJF: 0, GNF: 0, ISK: 0, JPY: 0, KMF: 0, KRW: 0,
  PYG: 0, RWF: 0, UGX: 0, VND: 0, VUV: 0, XAF: 0, XOF: 0, XPF: 0,
};

/** Convert integer ISO 4217 minor units to major units (27999 USD -> 279.99). */
export function minorToMajor(amount: number, currency: string): number {
  const digits = MINOR_UNIT_DIGITS[currency.toUpperCase()] ?? 2;
  return amount / 10 ** digits;
}

function collectVI(input: VerifiableIntentInput): { constraints: VIConstraint[]; mandates: VerifiableIntentInput[] } {
  const mandates: VerifiableIntentInput[] = [];
  const push = (m: unknown) => {
    if (isObj(m)) mandates.push(m as VerifiableIntentInput);
  };
  push(input);
  push(input.checkout_mandate);
  push(input.payment_mandate);
  if (Array.isArray((input as any).mandates)) for (const m of (input as any).mandates) push(m);
  const constraints: VIConstraint[] = [];
  for (const m of mandates) if (Array.isArray(m.constraints)) for (const c of m.constraints) if (isObj(c)) constraints.push(c as VIConstraint);
  return { constraints, mandates };
}

function disclosed<T extends Record<string, unknown>>(v: unknown): T | undefined {
  // Skip SD-JWT disclosure references {"...": "<hash>"}.
  if (!isObj(v) || "..." in v) return undefined;
  return v as T;
}

/**
 * Map a Mastercard Verifiable Intent L2 mandate (or a { checkout_mandate, payment_mandate } pair)
 * to IntentSeal. Pass decoded mandate claims, not the compact SD-JWT.
 *
 * - prompt_summary                                  -> userPrompt
 * - mandate.checkout.allowed_merchants allowed[].name -> allowedMerchants
 * - mandate.payment.allowed_payees allowed[].name     -> allowedMerchants (fallback)
 * - mandate.checkout.line_items acceptable_items[0].id -> requiredSkuOrItem
 * - mandate.payment.amount_range.max (minor units)  -> maxPrice, currency
 * - mandate.payment.budget.max (minor units)        -> maxPrice fallback
 * - exp                                             -> ttlMinutes
 *
 * Refundability is not a registered VI constraint; it comes from ctx.mustBeRefundable.
 */
export function fromVerifiableIntent(input: VerifiableIntentInput, ctx: AdapterContext = {}): AdapterResult {
  if (!isObj(input)) throw new AdapterError("Verifiable Intent mandate", ["mandate"]);
  const { constraints, mandates } = collectVI(input);
  const unmapped: string[] = [];
  const draft: Draft = {};

  draft.userPrompt = mandates.map((m) => str(m.prompt_summary)).find(Boolean);
  draft.agentId = mandates.map((m) => str(m.agentId)).find(Boolean);
  const exp = mandates.map((m) => m.exp).find((e) => typeof e === "number");
  draft.ttlMinutes = ttlUntil(exp, ctx);

  let budget: { max: number; currency: string } | undefined;
  for (const c of constraints) {
    switch (c.type) {
      case "mandate.checkout.allowed_merchants":
      case "mandate.payment.allowed_payees": {
        const names = Array.isArray(c.allowed)
          ? (c.allowed as unknown[]).map((a) => str(disclosed(a)?.name)).filter((n): n is string => !!n)
          : [];
        if (names.length && (c.type === "mandate.checkout.allowed_merchants" || !draft.allowedMerchants)) {
          draft.allowedMerchants = names;
        }
        break;
      }
      case "mandate.checkout.line_items": {
        const ids: string[] = [];
        if (Array.isArray(c.items)) {
          for (const li of c.items as unknown[]) {
            const acc = disclosed(li)?.acceptable_items;
            if (Array.isArray(acc)) for (const it of acc) {
              const id = str(disclosed(it)?.id);
              if (id) ids.push(id);
            }
          }
        }
        if (ids.length && !draft.requiredSkuOrItem) draft.requiredSkuOrItem = ids[0];
        if (ids.length > 1) unmapped.push(`line_items alternatives: ${ids.slice(1).join(", ")}`);
        break;
      }
      case "mandate.payment.amount_range": {
        const cur = str(c.currency);
        const max = num(c.max);
        if (cur) draft.currency = cur;
        if (max !== undefined && cur) draft.maxPrice = minorToMajor(max, cur);
        break;
      }
      case "mandate.payment.budget": {
        const cur = str(c.currency);
        const max = num(c.max);
        if (max !== undefined && cur) budget = { max, currency: cur };
        break;
      }
      default:
        unmapped.push(c.type);
    }
  }
  if (draft.maxPrice === undefined && budget) {
    draft.maxPrice = minorToMajor(budget.max, budget.currency);
    draft.currency ??= budget.currency;
  }
  return finish("Verifiable Intent mandate", draft, ctx, unmapped);
}
