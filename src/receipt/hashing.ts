// Ops-parameterized hashing/commitment helpers shared by the node sign
// and verify paths and the WebCrypto browser verifier. Every function
// takes a ReceiptOps — callers pick nodeOps or webOps; this module
// imports neither so it bundles clean for the browser.

import { canonicalizeJson } from "./jcs";
import { bytesToHex, hexToBytes, type ReceiptOps, utf8 } from "./ops";

// Members excluded from the signing input (the ShownForm receipt spec section 2.2).
const EXCLUDED_FROM_SIGNING_INPUT = new Set(["signature", "signatureAlg", "unsigned"]);

function signingInput(doc: object): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(doc)) {
    if (!EXCLUDED_FROM_SIGNING_INPUT.has(k)) out[k] = v;
  }
  return out;
}

/** Raw 32-byte SHA-256 digest of JCS(signingInput). This is the Ed25519 message. */
export async function signingInputHash(doc: object, ops: ReceiptOps): Promise<Uint8Array> {
  return ops.sha256(utf8(canonicalizeJson(signingInput(doc))));
}

/** Hex SHA-256 of JCS(receipt minus signature, signatureAlg, unsigned). */
export async function computeReceiptHash(receipt: object, ops: ReceiptOps): Promise<string> {
  return bytesToHex(await signingInputHash(receipt, ops));
}

/** Events hash with the same rules as receipts (the ShownForm receipt spec section 6.2). */
export async function computeEventHash(event: object, ops: ReceiptOps): Promise<string> {
  return bytesToHex(await signingInputHash(event, ops));
}

/** `sfk_` plus the first 16 hex chars of SHA-256(raw 32-byte public key). */
export async function keyIdFor(publicKey: Uint8Array | string, ops: ReceiptOps): Promise<string> {
  const raw = publicKey instanceof Uint8Array ? publicKey : hexToBytes(publicKey, "publicKey");
  if (raw.length !== 32) throw new TypeError("Ed25519 public key must be 32 bytes");
  return `sfk_${bytesToHex(await ops.sha256(raw)).slice(0, 16)}`;
}

/**
 * HMAC-SHA256 commitment as lowercase hex. The key is a per-submission
 * `mac_key` or `fingerprint_key` (bytes or hex); the data is whatever the
 * spec commits. String data is hashed as UTF-8 bytes (JCS(payloadObject),
 * exact consent text, a destination), byte data is hashed as-is (files).
 */
export async function hmacCommit(
  key: Uint8Array | string,
  data: Uint8Array | string,
  ops: ReceiptOps,
): Promise<string> {
  const keyBytes = key instanceof Uint8Array ? key : hexToBytes(key, "key");
  const dataBytes = data instanceof Uint8Array ? data : utf8(data);
  return bytesToHex(await ops.hmacSha256(keyBytes, dataBytes));
}
