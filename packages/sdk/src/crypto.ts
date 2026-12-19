/**
 * Canonicalization, hashing and offline Ed25519 verification.
 *
 * Uses Web Crypto (globalThis.crypto.subtle), which is available in Node 20+,
 * browsers, Deno, Bun, Workers and edge runtimes. No runtime dependencies.
 */

import type { EvidencePacket, IntentReceipt, MandateConstraints, Verdict } from "./types.js";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/**
 * IntentSeal canonical JSON: object keys sorted by UTF-16 code unit order at every
 * level, array order preserved, no whitespace, standard JSON string escaping.
 * Equivalent to JSON.stringify over a recursively key-sorted copy.
 */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src).sort()) {
      if (src[key] !== undefined) out[key] = sortKeys(src[key]);
    }
    return out;
  }
  return value as Json;
}

const encoder = new TextEncoder();

function subtle(): SubtleCrypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || !c.subtle) {
    throw new Error("Web Crypto (crypto.subtle) is not available in this runtime; Node 20+ is required.");
  }
  return c.subtle;
}

function toHex(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (const b of view) out += b.toString(16).padStart(2, "0");
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  if (typeof atob === "function") {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  throw new Error("No base64 decoder available in this runtime.");
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** Lowercase hex SHA-256 of a UTF-8 string. */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  return toHex(await subtle().digest("SHA-256", data as BufferSource));
}

/** Recompute the intentHash commitment for a set of mandate constraints. */
export async function computeIntentHash(constraints: MandateConstraints | Record<string, unknown>): Promise<string> {
  return sha256Hex(canonicalize(constraints));
}

/** SHA-256 fingerprint of a base64 raw Ed25519 public key, as returned by /api/public-key. */
export async function publicKeyFingerprint(publicKeyBase64: string): Promise<string> {
  return sha256Hex(base64ToBytes(publicKeyBase64));
}

const SPKI_ED25519_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----BEGIN [^-]+-----/, "").replace(/-----END [^-]+-----/, "").replace(/\s+/g, "");
  return base64ToBytes(body);
}

/**
 * Accepts a base64 raw 32-byte key, a base64 SPKI key, or a PEM public key and
 * returns the raw 32 bytes.
 */
export function normalizePublicKey(key: string): Uint8Array {
  let bytes = key.includes("-----BEGIN") ? pemToDer(key) : base64ToBytes(key.trim());
  if (bytes.length === 44 && SPKI_ED25519_PREFIX.every((b, i) => bytes[i] === b)) bytes = bytes.subarray(12);
  if (bytes.length !== 32) throw new Error(`Expected a 32-byte Ed25519 public key, got ${bytes.length} bytes.`);
  return bytes;
}

async function importEd25519(raw: Uint8Array): Promise<CryptoKey> {
  const s = subtle();
  try {
    return await s.importKey("raw", raw as BufferSource, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    // Older runtimes only accept SPKI for Ed25519.
    const spki = new Uint8Array(SPKI_ED25519_PREFIX.length + raw.length);
    spki.set(SPKI_ED25519_PREFIX, 0);
    spki.set(raw, SPKI_ED25519_PREFIX.length);
    return s.importKey("spki", spki as BufferSource, { name: "Ed25519" }, false, ["verify"]);
  }
}

/** Verify an Ed25519 signature (base64) over a UTF-8 message with a public key in any supported encoding. */
export async function verifyEd25519(message: string | Uint8Array, signatureBase64: string, publicKey: string): Promise<boolean> {
  try {
    const key = await importEd25519(normalizePublicKey(publicKey));
    const sig = base64ToBytes(signatureBase64);
    if (sig.length !== 64) return false;
    const data = typeof message === "string" ? encoder.encode(message) : message;
    return await subtle().verify({ name: "Ed25519" }, key, sig as BufferSource, data as BufferSource);
  } catch {
    return false;
  }
}

function withoutSignature<T extends { signature?: unknown }>(obj: T): Omit<T, "signature"> {
  const { signature: _drop, ...rest } = obj;
  return rest;
}

export interface OfflineVerifyOptions {
  /** Protocol public key (base64 raw, SPKI base64 or PEM). When given, the receipt key must match it. */
  publicKey?: string;
  /** Evaluation time. Defaults to now. */
  now?: Date | number;
}

export interface OfflineVerifyResult {
  valid: boolean;
  receiptId: string | null;
  signatureValid: boolean;
  hashIntegrityValid: boolean;
  expired: boolean;
  /** null when no trusted protocol key was supplied. */
  publicKeyMatch: boolean | null;
  reasons: string[];
  recomputedHash: string | null;
}

/**
 * Verify a receipt locally, without calling the API.
 *
 * - intentHash must equal SHA-256(canonical(constraints))
 * - signature must verify over canonical(receipt without signature)
 * - the receipt must not be past expiresAt
 * - if a protocol key is supplied, receipt.publicKey must match it
 */
export async function verifyReceiptOffline(
  receipt: IntentReceipt | Record<string, unknown>,
  options: OfflineVerifyOptions = {},
): Promise<OfflineVerifyResult> {
  const reasons: string[] = [];
  const r = receipt as Partial<IntentReceipt> & Record<string, unknown>;
  const receiptId = typeof r.receiptId === "string" ? r.receiptId : null;

  if (!r || typeof r !== "object" || !r.constraints || typeof r.constraints !== "object") {
    return {
      valid: false, receiptId, signatureValid: false, hashIntegrityValid: false, expired: false,
      publicKeyMatch: options.publicKey ? false : null, reasons: ["Receipt is missing constraints"], recomputedHash: null,
    };
  }

  const recomputedHash = await computeIntentHash(r.constraints as MandateConstraints);
  const hashIntegrityValid = typeof r.intentHash === "string" && r.intentHash.toLowerCase() === recomputedHash;
  if (!hashIntegrityValid) reasons.push("SHA-256 intentHash does not match canonical constraints; a sealed field was modified");

  let signatureValid = false;
  if (typeof r.signature === "string" && typeof r.publicKey === "string") {
    signatureValid = await verifyEd25519(canonicalize(withoutSignature(r)), r.signature, r.publicKey);
  }
  if (r.version !== "intentseal.v1" || r.algorithm !== "Ed25519") signatureValid = false;
  if (!signatureValid) reasons.push("Ed25519 signature is invalid");

  const now = options.now === undefined ? Date.now() : new Date(options.now).getTime();
  const expires = typeof r.expiresAt === "string" ? Date.parse(r.expiresAt) : NaN;
  const expired = !Number.isFinite(expires) || now > expires;
  if (expired) reasons.push("Receipt TTL has expired");

  let publicKeyMatch: boolean | null = null;
  if (options.publicKey) {
    try {
      const a = normalizePublicKey(options.publicKey);
      const b = typeof r.publicKey === "string" ? normalizePublicKey(r.publicKey) : new Uint8Array();
      publicKeyMatch = a.length === b.length && a.every((v, i) => v === b[i]);
    } catch {
      publicKeyMatch = false;
    }
    if (!publicKeyMatch) reasons.push("Receipt publicKey does not match the trusted protocol key");
  }

  const valid = signatureValid && hashIntegrityValid && !expired && publicKeyMatch !== false;
  if (valid) reasons.push("Receipt is valid: hash, Ed25519 signature, and TTL are confirmed");
  return { valid, receiptId, signatureValid, hashIntegrityValid, expired, publicKeyMatch, reasons, recomputedHash };
}

export interface EvidencePacketVerifyResult {
  signatureValid: boolean;
  receiptSignatureValid: boolean;
  receiptHashValid: boolean;
  publicKeyMatch: boolean | null;
  verdict: Verdict | null;
}

/** Verify the Ed25519 signature on an evidence packet and re-check the receipt it embeds. */
export async function verifyEvidencePacketOffline(
  packet: EvidencePacket | Record<string, unknown>,
  options: { publicKey?: string } = {},
): Promise<EvidencePacketVerifyResult> {
  const p = packet as Partial<EvidencePacket> & Record<string, unknown>;
  const key = typeof p.publicKey === "string" ? p.publicKey : "";
  const signatureValid =
    typeof p.signature === "string" && key !== "" &&
    (await verifyEd25519(canonicalize(withoutSignature(p)), p.signature, key));

  let receiptSignatureValid = false;
  let receiptHashValid = false;
  if (p.receipt && typeof p.receipt === "object") {
    const rc = await verifyReceiptOffline(p.receipt, { now: typeof p.createdAt === "string" ? new Date(p.createdAt) : undefined });
    receiptSignatureValid = rc.signatureValid;
    receiptHashValid = rc.hashIntegrityValid;
  }

  let publicKeyMatch: boolean | null = null;
  if (options.publicKey) {
    try {
      const a = normalizePublicKey(options.publicKey);
      const b = normalizePublicKey(key);
      publicKeyMatch = a.every((v, i) => v === b[i]);
    } catch {
      publicKeyMatch = false;
    }
  }
  return {
    signatureValid: signatureValid && publicKeyMatch !== false,
    receiptSignatureValid,
    receiptHashValid,
    publicKeyMatch,
    verdict: (p.verdict as Verdict) ?? null,
  };
}
