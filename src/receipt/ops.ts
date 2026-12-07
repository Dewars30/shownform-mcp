// Crypto-ops seam: the verifier's primitives are injectable so the same
// checks run on node:crypto server-side and WebCrypto in the browser.
// Implementations live in ops-node.ts and ops-web.ts; this file
// holds only the interface and byte helpers — no imports, no I/O.

export interface ReceiptOps {
  sha256(data: Uint8Array): Promise<Uint8Array>;
  hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array>;
  /** Verify an Ed25519 signature; `publicKey` is SPKI DER bytes. */
  ed25519Verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

export function hexToBytes(hex: string, what: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    throw new TypeError(`${what} must be lowercase hex`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

// RFC 4648 base64, canonical only (padding required, zero pad bits) —
// the wire encoding of C2SP notes. Pure JS: no Buffer, no atob/btoa.
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_REV = new Map([...B64_ALPHABET].map((c, i) => [c, i]));

export function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] as number;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 3) << 4) | (b1 === undefined ? 0 : b1 >> 4)];
    out +=
      b1 === undefined ? "=" : B64_ALPHABET[((b1 & 15) << 2) | (b2 === undefined ? 0 : b2 >> 6)];
    out += b2 === undefined ? "=" : B64_ALPHABET[b2 & 63];
  }
  return out;
}

/** Decodes canonical RFC 4648 base64; rejects non-canonical encodings. */
export function base64ToBytes(b64: string, what: string): Uint8Array {
  if (b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new TypeError(`${what} must be canonical base64`);
  }
  const pad = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((b64.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < b64.length; i += 4) {
    let v = 0;
    for (let j = 0; j < 4; j++) {
      const c = b64[i + j] as string;
      v = (v << 6) | (c === "=" ? 0 : (B64_REV.get(c) as number));
    }
    if (o < out.length) out[o++] = (v >> 16) & 0xff;
    if (o < out.length) out[o++] = (v >> 8) & 0xff;
    if (o < out.length) out[o++] = v & 0xff;
  }
  // Canonical encodings round-trip exactly; this also rejects nonzero pad bits.
  if (bytesToBase64(out) !== b64) {
    throw new TypeError(`${what} must be canonical base64`);
  }
  return out;
}

/** Max character count of a signed note (C2SP signed-note, receipt spec 5.1). */
export const MAX_NOTE_CHARS = 8192;

// C0/C1/DEL controls, checked by code point so no control character
// appears inside a regex literal. `allow` exempts one char code (the
// newline separator inside a signed note).
export function hasControlChar(s: string, allow?: number): boolean {
  for (const ch of s) {
    const n = ch.codePointAt(0) ?? 0;
    if (n !== allow && (n <= 0x1f || (n >= 0x7f && n <= 0x9f))) return true;
  }
  return false;
}

const SPKI_ED25519_PREFIX = hexToBytes("302a300506032b6570032100", "prefix");

/** SPKI DER for a raw 32-byte Ed25519 public key (hex or bytes). */
export function ed25519SpkiDer(publicKey: Uint8Array | string): Uint8Array {
  const raw = publicKey instanceof Uint8Array ? publicKey : hexToBytes(publicKey, "publicKey");
  if (raw.length !== 32) throw new TypeError("Ed25519 public key must be 32 bytes");
  const der = new Uint8Array(SPKI_ED25519_PREFIX.length + 32);
  der.set(SPKI_ED25519_PREFIX, 0);
  der.set(raw, SPKI_ED25519_PREFIX.length);
  return der;
}
