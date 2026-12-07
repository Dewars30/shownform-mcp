// C2SP signed-note + tlog-checkpoint format (the ShownForm receipt spec section 5.1). https://c2sp.org/signed-note, https://c2sp.org/tlog-checkpoint.
// Pure and ops-parameterized — no node:crypto — so the browser verifier
// can check checkpoint notes on WebCrypto (the kit/verify-page surface).
//
// The note text is three lines: origin, decimal tree size, base64 root.
// The Ed25519 log signature (signed-note signature type 0x01) covers the
// note text including its trailing newline; the signature line is
// "— <origin> base64(4-byte key ID || 64-byte signature)" where
// key ID = SHA-256(origin || 0x0A || 0x01 || public key)[:4].

import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  ed25519SpkiDer,
  hasControlChar,
  hexToBytes,
  MAX_NOTE_CHARS,
  type ReceiptOps,
  utf8,
} from "./ops";
import type { VerifyResult } from "./verify-core";

const NOTE_SIG_TYPE_ED25519 = 0x01;
const SHA256_SIZE = 32;
const ED25519_SIG_SIZE = 64;
const NOTE_SIG_BYTES = 4 + ED25519_SIG_SIZE;

/** The C2SP log origin for a tenant's transparency log (receipt spec 5.1). */
export function logOriginFor(tenantId: string): string {
  return `shownform/tenant/${tenantId}/log`;
}

export interface NoteSignature {
  /** Key name from the signature line — the log origin for log signatures. */
  keyName: string;
  /** The embedded 4-byte key ID as lowercase hex. */
  keyId: string;
  /** The raw Ed25519 signature as lowercase hex (128 chars). */
  signature: string;
}

export interface CheckpointNote {
  origin: string;
  treeSize: number;
  /** The tree root the note commits to, lowercase hex (64 chars). */
  rootHash: string;
  /** C2SP extension lines after the root (we never emit them). */
  extensions: string[];
  signatures: NoteSignature[];
  /** The exact signed text — origin + size + root + extensions, newline-terminated. */
  text: string;
}

// A note key name (and therefore our log origin, which doubles as the
// signature key name per tlog-checkpoint): non-empty, no whitespace, no
// "+", no control characters.
function requireKeyName(name: string, what: string): void {
  if (
    name.length === 0 ||
    name.length > 256 ||
    name.includes("+") ||
    /\s/.test(name) ||
    hasControlChar(name)
  ) {
    throw new TypeError(
      `${what} must be a non-empty note key name (no whitespace, "+", or control characters)`,
    );
  }
}

/** The signed note text: `origin\n<size>\n<base64 root>\n`. */
export function checkpointNoteText(
  origin: string,
  treeSize: number,
  rootHash: Uint8Array | string,
): string {
  requireKeyName(origin, "log origin");
  if (!Number.isSafeInteger(treeSize) || treeSize <= 0) {
    throw new RangeError("tree size must be a positive safe integer");
  }
  const root = rootHash instanceof Uint8Array ? rootHash : hexToBytes(rootHash, "rootHash");
  if (root.length !== SHA256_SIZE) {
    throw new TypeError("checkpoint root must be a 32-byte SHA-256 digest");
  }
  return `${origin}\n${treeSize}\n${bytesToBase64(root)}\n`;
}

/** The C2SP key ID for (key name, Ed25519 public key), 4 bytes as hex. */
export async function noteKeyId(
  keyName: string,
  publicKey: Uint8Array | string,
  ops: ReceiptOps,
): Promise<string> {
  const raw = publicKey instanceof Uint8Array ? publicKey : hexToBytes(publicKey, "publicKey");
  if (raw.length !== SHA256_SIZE) {
    throw new TypeError("Ed25519 public key must be 32 bytes");
  }
  const nameBytes = utf8(keyName);
  const data = new Uint8Array(nameBytes.length + 2 + SHA256_SIZE);
  data.set(nameBytes, 0);
  data[nameBytes.length] = 0x0a;
  data[nameBytes.length + 1] = NOTE_SIG_TYPE_ED25519;
  data.set(raw, nameBytes.length + 2);
  return bytesToHex(await ops.sha256(data)).slice(0, 8);
}

/** The signature-line payload: 4-byte key ID || 64-byte signature. */
export function noteSignaturePayload(keyId: Uint8Array, signature: Uint8Array): string {
  const out = new Uint8Array(NOTE_SIG_BYTES);
  out.set(keyId, 0);
  out.set(signature, 4);
  return bytesToBase64(out);
}

const SIG_LINE = /^— (\S+) ([A-Za-z0-9+/]+={0,2})$/;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
// Every ASCII control character except the newline separator.

/** Parses a signed note into its checkpoint fields. Throws TypeError on any malformed input. */
export function parseCheckpointNote(note: string): CheckpointNote {
  if (note.length === 0 || note.length > MAX_NOTE_CHARS) {
    throw new TypeError("a signed note must be 1–8192 characters");
  }
  if (hasControlChar(note, 0x0a)) {
    throw new TypeError("a signed note must not contain control characters other than newline");
  }
  const sep = note.lastIndexOf("\n\n");
  if (sep < 0) {
    throw new TypeError("a signed note needs a blank line before its signature lines");
  }
  const text = note.slice(0, sep + 1); // includes its final newline: the signed message
  const sigSection = note.slice(sep + 2);
  if (!sigSection.endsWith("\n")) {
    throw new TypeError("signature lines must be newline-terminated");
  }
  const sigLines = sigSection.slice(0, -1).split("\n");
  if (sigLines.length === 0 || sigLines.some((l) => l === "")) {
    throw new TypeError("a signed note needs at least one signature line");
  }
  const signatures: NoteSignature[] = sigLines.map((line) => {
    const m = SIG_LINE.exec(line);
    if (m === null) throw new TypeError("malformed signature line");
    const [, keyName, b64] = m as unknown as [string, string, string];
    if (keyName.includes("+")) {
      throw new TypeError("a key name must not contain '+'");
    }
    const raw = base64ToBytes(b64, "note signature");
    if (raw.length !== NOTE_SIG_BYTES) {
      throw new TypeError(
        "an Ed25519 note signature is 68 bytes (4-byte key ID + 64-byte signature)",
      );
    }
    return {
      keyName,
      keyId: bytesToHex(raw.subarray(0, 4)),
      signature: bytesToHex(raw.subarray(4)),
    };
  });
  // Duplicate (name, keyId) pairs are forbidden by the note spec.
  const seen = new Set(signatures.map((s) => `${s.keyName}+${s.keyId}`));
  if (seen.size !== signatures.length) {
    throw new TypeError("duplicate key name and key ID in signature lines");
  }

  const bodyLines = text.slice(0, -1).split("\n");
  if (bodyLines.length < 3 || bodyLines.some((l) => l === "")) {
    throw new TypeError("a checkpoint body needs at least three non-empty lines");
  }
  const [origin, sizeStr, rootB64, ...extensions] = bodyLines as [
    string,
    string,
    string,
    ...string[],
  ];
  requireKeyName(origin, "log origin");
  if (!DECIMAL.test(sizeStr)) {
    throw new TypeError("checkpoint tree size must be canonical ASCII decimal");
  }
  const treeSize = Number(sizeStr);
  if (!Number.isSafeInteger(treeSize) || treeSize < 1) {
    throw new TypeError("checkpoint tree size must be a positive safe integer");
  }
  const root = base64ToBytes(rootB64, "checkpoint root hash");
  if (root.length !== SHA256_SIZE) {
    throw new TypeError("checkpoint root hash must decode to 32 bytes");
  }
  return { origin, treeSize, rootHash: bytesToHex(root), extensions, signatures, text };
}

/**
 * Verifies a signed checkpoint note: strict format, then the log's
 * signature line — its key name must be the note's origin and its
 * embedded key ID the C2SP binding for the given public key — verified
 * over the exact signed text. Other signers' lines are ignored (note spec).
 */
export async function verifyCheckpointNoteImpl(
  note: string,
  publicKey: Uint8Array | string,
  ops: ReceiptOps,
): Promise<VerifyResult> {
  let parsed: CheckpointNote;
  try {
    parsed = parseCheckpointNote(note);
  } catch (e) {
    return {
      ok: false,
      reason: `the checkpoint is not a valid tlog-checkpoint note (${e instanceof Error ? e.message : "malformed"})`,
      warnings: [],
    };
  }
  const expectedKeyId = await noteKeyId(parsed.origin, publicKey, ops);
  // The dedupe check in the parser guarantees at most one matching line.
  const candidate = parsed.signatures.find(
    (s) => s.keyName === parsed.origin && s.keyId === expectedKeyId,
  );
  if (candidate === undefined) {
    return {
      ok: false,
      reason: "the checkpoint carries no signature line for the log's signing key",
      warnings: [],
    };
  }
  const pkDer = ed25519SpkiDer(publicKey);
  const message = utf8(parsed.text);
  const ok = await ops.ed25519Verify(pkDer, message, hexToBytes(candidate.signature, "signature"));
  if (!ok) {
    return {
      ok: false,
      reason: "the checkpoint signature does not verify against the log's published key",
      warnings: [],
    };
  }
  return { ok: true, reason: null, warnings: [] };
}
