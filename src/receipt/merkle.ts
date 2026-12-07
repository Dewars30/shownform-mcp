// RFC 6962 Merkle-tree primitives for the per-tenant transparency log
// (the ShownForm receipt spec section 5.1). Ops-parameterized like
// hashing.ts so the same math runs on node:crypto and WebCrypto; this
// module imports neither. Proof generation takes the whole leaf-hash
// list — tree persistence decides what to cache; all hashing lives here.
//
// Leaf hashing is RFC 6962 (SHA-256 over 0x00 || leafData) with a
// receipt-vs-event tag byte inside leafData so the two hash kinds the
// log appends can never alias (implementation decisions).

import { bytesToHex, hexToBytes, type ReceiptOps } from "./ops";

/** Which signed document a log leaf commits to (receipt spec 5.1). */
export type MerkleLeafKind = "receipt" | "event";

const LEAF_TAG: Record<MerkleLeafKind, number> = { receipt: 0x00, event: 0x01 };
const SHA256_SIZE = 32;

function requireHashBytes(value: Uint8Array, what: string): Uint8Array {
  if (value.length !== SHA256_SIZE) {
    throw new TypeError(`${what} must be a 32-byte SHA-256 digest`);
  }
  return value;
}

function digestBytes(value: Uint8Array | string, what: string): Uint8Array {
  return requireHashBytes(value instanceof Uint8Array ? value : hexToBytes(value, what), what);
}

/** The 33-byte leaf preimage stored in the log: kind tag || digest. */
export function merkleLeafData(kind: MerkleLeafKind, digest: Uint8Array | string): Uint8Array {
  const d = digestBytes(digest, "leaf digest");
  const out = new Uint8Array(1 + d.length);
  out[0] = LEAF_TAG[kind];
  out.set(d, 1);
  return out;
}

/** SHA-256(0x00 || tag || digest) — the RFC 6962 leaf hash of leafData. */
export async function merkleLeafHash(
  kind: MerkleLeafKind,
  digest: Uint8Array | string,
  ops: ReceiptOps,
): Promise<Uint8Array> {
  const leafData = merkleLeafData(kind, digest);
  const preimage = new Uint8Array(1 + leafData.length);
  preimage[0] = 0x00;
  preimage.set(leafData, 1);
  return ops.sha256(preimage);
}

/** SHA-256(0x01 || left || right) — the RFC 6962 interior-node hash. */
export async function merkleNodeHash(
  left: Uint8Array | string,
  right: Uint8Array | string,
  ops: ReceiptOps,
): Promise<Uint8Array> {
  const l = digestBytes(left, "left node");
  const r = digestBytes(right, "right node");
  const preimage = new Uint8Array(1 + SHA256_SIZE * 2);
  preimage[0] = 0x01;
  preimage.set(l, 1);
  preimage.set(r, 1 + SHA256_SIZE);
  return ops.sha256(preimage);
}

// --- tree math over an array of precomputed leaf hashes ---------------------

/** Largest power of two strictly below n (n >= 2) — RFC 6962's split point k. */
function largestPow2Below(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

// Bit helpers: JS bitwise operators coerce to int32, so all bit math is
// done with floor-division, which stays exact for every safe integer.
function bitLen(a: number, b: number): number {
  // bits.Len64(a ^ b): the bit count up to and including the highest
  // position where a and b differ; 0 when they are equal.
  let highest = 0;
  let i = 0;
  while (a > 0 || b > 0) {
    i++;
    if (a % 2 !== b % 2) highest = i;
    a = Math.floor(a / 2);
    b = Math.floor(b / 2);
  }
  return highest;
}

function popCount(x: number): number {
  let n = 0;
  while (x > 0) {
    n += x % 2;
    x = Math.floor(x / 2);
  }
  return n;
}

function trailingZeros(x: number): number {
  // Callers only pass x > 0.
  let n = 0;
  while (x % 2 === 0) {
    x = Math.floor(x / 2);
    n++;
  }
  return n;
}

function bitAt(x: number, i: number): number {
  return Math.floor(x / 2 ** i) % 2;
}

function requireSize(n: number, what: string): void {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new RangeError(`${what} must be a non-negative safe integer`);
  }
}

async function mthRange(
  leafHashes: readonly Uint8Array[],
  lo: number,
  hi: number,
  ops: ReceiptOps,
): Promise<Uint8Array> {
  const n = hi - lo;
  if (n === 0) return ops.sha256(new Uint8Array(0));
  const first = leafHashes[lo];
  if (n === 1) {
    if (first === undefined || first.length !== 32) {
      throw new TypeError("each leaf hash must be a 32-byte SHA-256 digest");
    }
    return first;
  }
  const k = largestPow2Below(n);
  const l = await mthRange(leafHashes, lo, lo + k, ops);
  const r = await mthRange(leafHashes, lo + k, hi, ops);
  return merkleNodeHash(l, r, ops);
}

/** RFC 6962 MTH over leaf hashes; the empty tree hashes the empty string. */
export async function merkleRoot(
  leafHashes: readonly Uint8Array[],
  ops: ReceiptOps,
): Promise<Uint8Array> {
  return mthRange(leafHashes, 0, leafHashes.length, ops);
}

// --- inclusion proofs (RFC 6962 section 2.1.1) -------------------------------

async function pathRange(
  leafHashes: readonly Uint8Array[],
  m: number,
  lo: number,
  hi: number,
  ops: ReceiptOps,
  out: Uint8Array[],
): Promise<void> {
  const n = hi - lo;
  if (n === 1) return;
  const k = largestPow2Below(n);
  if (m < lo + k) {
    await pathRange(leafHashes, m, lo, lo + k, ops, out);
    out.push(await mthRange(leafHashes, lo + k, hi, ops));
  } else {
    await pathRange(leafHashes, m, lo + k, hi, ops, out);
    out.push(await mthRange(leafHashes, lo, lo + k, ops));
  }
}

/** The audit path PATH(m, D[n]) for the leaf at `index`, bottom-up. */
export async function merkleInclusionProof(
  leafHashes: readonly Uint8Array[],
  index: number,
  ops: ReceiptOps,
): Promise<Uint8Array[]> {
  requireSize(index, "index");
  if (index >= leafHashes.length) {
    throw new RangeError(`index ${index} is beyond tree size ${leafHashes.length}`);
  }
  const out: Uint8Array[] = [];
  await pathRange(leafHashes, index, 0, leafHashes.length, ops, out);
  return out;
}

// chainInner / chainBorderRight / decompInclProof follow the
// transparency-dev/merkle compact verification (verified against the
// RFC 6962 section 2.1.3 worked example in test/merkle.test.ts).

async function chainInner(
  seed: Uint8Array,
  proof: readonly Uint8Array[],
  index: number,
  ops: ReceiptOps,
): Promise<Uint8Array> {
  let r = seed;
  for (const [i, p] of proof.entries()) {
    r = bitAt(index, i) === 0 ? await merkleNodeHash(r, p, ops) : await merkleNodeHash(p, r, ops);
  }
  return r;
}

async function chainBorderRight(
  seed: Uint8Array,
  proof: readonly Uint8Array[],
  ops: ReceiptOps,
): Promise<Uint8Array> {
  let r = seed;
  for (const p of proof) r = await merkleNodeHash(p, r, ops);
  return r;
}

// Splitting point between inner and border nodes: where the paths to
// leaves `index` and `size-1` diverge.
function decompInclProof(index: number, size: number): { inner: number; border: number } {
  const inner = bitLen(index, size - 1);
  const border = popCount(Math.floor(index / 2 ** inner));
  return { inner, border };
}

export interface InclusionProof {
  index: number;
  treeSize: number;
  leafHash: Uint8Array | string;
  path: readonly (Uint8Array | string)[];
  root: Uint8Array | string;
}

/**
 * Recomputes the tree root an inclusion proof commits to. Returns null
 * when the proof is structurally impossible for (index, treeSize) —
 * out-of-range index, non-32-byte hashes, or a path of the wrong length.
 */
export async function rootFromInclusionProof(
  index: number,
  treeSize: number,
  leafHash: Uint8Array | string,
  path: readonly (Uint8Array | string)[],
  ops: ReceiptOps,
): Promise<Uint8Array | null> {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(treeSize)) return null;
  if (index < 0 || treeSize <= 0 || index >= treeSize) return null;
  let pathBytes: Uint8Array[];
  try {
    const leaf = digestBytes(leafHash, "leafHash");
    pathBytes = path.map((p) => digestBytes(p, "path element"));
    const { inner, border } = decompInclProof(index, treeSize);
    if (pathBytes.length !== inner + border) return null;
    const res = await chainInner(leaf, pathBytes.slice(0, inner), index, ops);
    return await chainBorderRight(res, pathBytes.slice(inner), ops);
  } catch {
    return null;
  }
}

/** True iff the proof recomputes exactly the claimed root. */
export async function verifyInclusionProof(
  proof: InclusionProof,
  ops: ReceiptOps,
): Promise<boolean> {
  try {
    const computed = await rootFromInclusionProof(
      proof.index,
      proof.treeSize,
      proof.leafHash,
      proof.path,
      ops,
    );
    const expected = digestBytes(proof.root, "root");
    return computed !== null && bytesToHex(computed) === bytesToHex(expected);
  } catch {
    return false;
  }
}

// --- consistency proofs (RFC 6962 section 2.1.2) -----------------------------

async function subproofRange(
  leafHashes: readonly Uint8Array[],
  m: number,
  lo: number,
  hi: number,
  known: boolean,
  ops: ReceiptOps,
  out: Uint8Array[],
): Promise<void> {
  const n = hi - lo;
  if (m === n) {
    if (!known) out.push(await mthRange(leafHashes, lo, hi, ops));
    return;
  }
  const k = largestPow2Below(n);
  if (m <= k) {
    await subproofRange(leafHashes, m, lo, lo + k, known, ops, out);
    out.push(await mthRange(leafHashes, lo + k, hi, ops));
  } else {
    await subproofRange(leafHashes, m - k, lo + k, hi, false, ops, out);
    out.push(await mthRange(leafHashes, lo, lo + k, ops));
  }
}

/**
 * The consistency proof PROOF(oldSize, D[n]): the minimal node list that
 * proves the first `oldSize` leaf hashes are unchanged in the full tree.
 * Throws for oldSize <= 0 or beyond the leaf list (a consistency proof
 * from the empty tree is undefined by RFC 6962).
 */
export async function merkleConsistencyProof(
  leafHashes: readonly Uint8Array[],
  oldSize: number,
  ops: ReceiptOps,
): Promise<Uint8Array[]> {
  requireSize(oldSize, "oldSize");
  if (oldSize <= 0 || oldSize > leafHashes.length) {
    throw new RangeError(`oldSize ${oldSize} out of range for tree of ${leafHashes.length} leaves`);
  }
  const out: Uint8Array[] = [];
  await subproofRange(leafHashes, oldSize, 0, leafHashes.length, true, ops, out);
  return out;
}

async function chainInnerRight(
  seed: Uint8Array,
  proof: readonly Uint8Array[],
  index: number,
  ops: ReceiptOps,
): Promise<Uint8Array> {
  let r = seed;
  for (const [i, p] of proof.entries()) {
    if (bitAt(index, i) === 1) r = await merkleNodeHash(p, r, ops);
  }
  return r;
}

// Slices of the consistency proof that rebuild the old tree's root for a
// non-perfect old tree: inner nodes under the old root, then the border
// nodes (left siblings only) inside it.
function decompSubproof(
  oldSize: number,
  newSize: number,
  border: number,
  proof: readonly Uint8Array[],
): { subInner: Uint8Array[]; subBorder: Uint8Array[] } {
  const h = bitLen(oldSize - 1, 0); // height of the [0, oldSize) subtree
  const forkLevel = bitLen(oldSize - 1, newSize - 1);
  const shift = trailingZeros(oldSize);
  const subInner = Math.min(h, forkLevel) - shift;
  const inner = forkLevel - shift;
  const subBorder = Math.max(0, border - popCount(Math.floor((oldSize - 1) / 2 ** h)));
  return {
    subInner: proof.slice(0, subInner),
    subBorder: proof.slice(inner, inner + subBorder),
  };
}

/**
 * Recomputes the NEW tree's root from a consistency proof, requiring the
 * proof to rebuild exactly `oldRoot` for the first `oldSize` leaves.
 * Returns null on any malformed proof, out-of-range sizes, a proof that
 * rebuilds a different old root (rewritten history), or non-32-byte hashes.
 * oldSize == newSize requires an empty proof and returns oldRoot (the
 * caller compares it to the claimed new root).
 */
export async function rootFromConsistencyProof(
  oldSize: number,
  newSize: number,
  oldRoot: Uint8Array | string,
  path: readonly (Uint8Array | string)[],
  ops: ReceiptOps,
): Promise<Uint8Array | null> {
  if (!Number.isSafeInteger(oldSize) || !Number.isSafeInteger(newSize)) return null;
  if (oldSize <= 0 || newSize < oldSize) return null;
  try {
    const oldRootBytes = digestBytes(oldRoot, "oldRoot");
    if (oldSize === newSize) return path.length === 0 ? oldRootBytes : null;
    if (path.length === 0) return null;
    const pathBytes = path.map((p) => digestBytes(p, "path element"));

    const { inner: forkLevel, border } = decompInclProof(oldSize - 1, newSize);
    const shift = trailingZeros(oldSize);
    const inner = forkLevel - shift;
    let seed: Uint8Array;
    let pStart: number;
    if (oldSize === 2 ** shift) {
      // The old tree is perfect: it is its own rightmost subtree, whose
      // root is not in the proof — the verifier supplies it.
      seed = oldRootBytes;
      pStart = 0;
    } else {
      const first = pathBytes[0];
      if (first === undefined) return null;
      seed = first;
      pStart = 1;
    }
    if (pathBytes.length !== pStart + inner + border) return null;
    const rest = pathBytes.slice(pStart);
    const mask = Math.floor((oldSize - 1) / 2 ** shift);
    if (pStart === 1) {
      const { subInner, subBorder } = decompSubproof(oldSize, newSize, border, rest);
      let rebuilt = await chainInnerRight(seed, subInner, mask, ops);
      rebuilt = await chainBorderRight(rebuilt, subBorder, ops);
      if (bytesToHex(rebuilt) !== bytesToHex(oldRootBytes)) return null;
    }
    const res = await chainInner(seed, rest.slice(0, inner), mask, ops);
    return chainBorderRight(res, rest.slice(inner), ops);
  } catch {
    return null;
  }
}

export interface ConsistencyProof {
  oldSize: number;
  oldRoot: Uint8Array | string;
  newSize: number;
  newRoot: Uint8Array | string;
  path: readonly (Uint8Array | string)[];
}

/**
 * True iff `path` proves the append-only property between the two
 * checkpoints: the first oldSize leaves of the tree rooted at newRoot
 * hash to oldRoot, and the whole thing hashes to newRoot.
 */
export async function verifyConsistencyProof(
  proof: ConsistencyProof,
  ops: ReceiptOps,
): Promise<boolean> {
  try {
    const computed = await rootFromConsistencyProof(
      proof.oldSize,
      proof.newSize,
      proof.oldRoot,
      proof.path,
      ops,
    );
    const expected = digestBytes(proof.newRoot, "newRoot");
    return computed !== null && bytesToHex(computed) === bytesToHex(expected);
  } catch {
    return false;
  }
}
