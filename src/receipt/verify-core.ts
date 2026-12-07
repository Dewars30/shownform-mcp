// Shared verification logic (the ShownForm receipt spec section 9), parameterized
// by ReceiptOps so the same code runs on node:crypto and WebCrypto.
// verify.ts binds these to nodeOps; web.ts binds them to webOps.

import type { ICryptoEngine } from "pkijs";
import { computeReceiptHash, keyIdFor, signingInputHash } from "./hashing";
import {
  deriveAttestation,
  jwkPublicKeyBytes,
  jwkThumbprint,
  MAX_SIGNATURE_LIFETIME_SECONDS,
  parseSignatureHeader,
  parseSignatureInput,
  REQUIRED_COVERED_COMPONENTS,
  serializeSignatureParams,
} from "./http-sig";
import {
  type MerkleLeafKind,
  merkleLeafHash,
  rootFromInclusionProof,
  verifyConsistencyProof,
} from "./merkle";
import {
  type CheckpointNote,
  logOriginFor,
  noteKeyId,
  parseCheckpointNote,
  verifyCheckpointNoteImpl,
} from "./note";
import { bytesToHex, ed25519SpkiDer, hexToBytes, type ReceiptOps, utf8 } from "./ops";
import {
  checkpointMemberSchema,
  checkpointViewSchema,
  eventSchema,
  type KeyHistory,
  keyHistorySchema,
  proofBundleViewSchema,
  type RangePackManifest,
  type Receipt,
  rangePackManifestSchema,
  receiptSchema,
  requestSignatureSchema,
  revocationRescueMemberSchema,
  timestampAnchorSchema,
} from "./schema";
import type { TimestampTrustAnchor } from "./timestamp";

/**
 * The stage a verification failure came from, so callers can classify
 * without parsing `reason`: `document` — the signed document itself
 * (schema, canonicalization, signature); `key-history` — the supplied
 * key history or the key's status in it; `evidence` — attached unsigned
 * evidence (checkpoint, timestamp anchor, rescue material); `internal`
 * — the check could not run (e.g. no pkijs crypto engine).
 */
export type VerifyFailure = "document" | "key-history" | "evidence" | "internal";

/** Structured result for every verifier in this package. */
export interface VerifyResult {
  ok: boolean;
  /** Why it failed; null when ok. Wording follows ShownForm's claims rules. */
  reason: string | null;
  /** Non-fatal notes (missing anchor, convenience-copy mismatch, stub anchor allowed). */
  warnings: string[];
  /** Which stage failed — set by verifiers that distinguish the stages. */
  failure?: VerifyFailure;
  /**
   * How a served timestamp anchor was treated (receipt verifiers only):
   * `verified` — a token chained to a supplied trust anchor;
   * `unverified` — present but no trust anchors were supplied; `stub` —
   * accepted under allowStubAnchor and never independent.
   */
  anchor?: "verified" | "unverified" | "stub";
}

function fail(reason: string, warnings: string[] = [], failure?: VerifyFailure): VerifyResult {
  return { ok: false, reason, warnings, ...(failure === undefined ? {} : { failure }) };
}

function pass(warnings: string[] = []): VerifyResult {
  return { ok: true, reason: null, warnings };
}

function firstIssue(error: { issues: Array<{ message: string }> }): string {
  return error.issues[0]?.message ?? "schema mismatch";
}

type HistoryKey = KeyHistory["keys"][number];

/**
 * Shared options for every verifier. `allowStubAnchor` accepts a stub
 * timestamp anchor (with the honest warning); `tsaAnchors` supplies RFC
 * 3161 trust anchors so `unsigned.timestampAnchor` tokens are actually
 * verified — without them an anchor can only be described, not trusted.
 */
export interface VerifyOpts {
  allowStubAnchor?: boolean;
  tsaAnchors?: TimestampTrustAnchor[];
}

/**
 * The key checks from the ShownForm receipt spec section 9 step 2, shared by receipts
 * and events. `at` is the document's own timestamp (receivedAt or at).
 */
async function findUsableKey(
  history: KeyHistory,
  keyId: string,
  at: string,
  ops: ReceiptOps,
): Promise<{ key?: HistoryKey; reason?: string }> {
  const key = history.keys.find((k) => k.keyId === keyId);
  if (key && key.keyId !== (await keyIdFor(key.publicKey, ops))) {
    // The published entry binds its id to its public key; a forged
    // pairing must not stand in for a tenant's real key.
    return { reason: `key history entry ${key.keyId} does not match its public key` };
  }
  if (!key) {
    return { reason: `signing key ${keyId} is not in this tenant's published key history` };
  }
  if (key.revokedAt !== null) {
    return {
      reason: `the signing key was revoked at ${key.revokedAt}; receipts signed with it are not reliable`,
    };
  }
  const t = Date.parse(at);
  if (t < Date.parse(key.validFrom) || (key.validTo !== null && t > Date.parse(key.validTo))) {
    return {
      reason: `the signing key was not valid at ${at} (valid from ${key.validFrom}${key.validTo === null ? "" : ` to ${key.validTo}`})`,
    };
  }
  return { key };
}

/**
 * A signed checkpoint note against the tenant's published key history:
 * strict parse, log-origin binding (the note must claim this tenant's
 * log, or a same-key foreign log could be replayed), then a signature
 * line for a history key whose C2SP key-ID binding matches, verified
 * over the note text. A revoked key fails the note the same way it
 * fails a receipt; a note carries no timestamp, so the
 * [validFrom, validTo] window cannot be applied to it.
 */
async function verifyNoteAgainstHistory(
  noteText: string,
  history: KeyHistory,
  ops: ReceiptOps,
): Promise<{ note?: CheckpointNote; reason?: string }> {
  let note: CheckpointNote;
  try {
    note = parseCheckpointNote(noteText);
  } catch (e) {
    return {
      reason: `the checkpoint is not a valid tlog-checkpoint note (${e instanceof Error ? e.message : "malformed"})`,
    };
  }
  if (note.origin !== logOriginFor(history.tenantId)) {
    return { reason: "the checkpoint's log origin does not match this tenant's transparency log" };
  }
  const candidates: HistoryKey[] = [];
  for (const k of history.keys) {
    const kid = await noteKeyId(note.origin, k.publicKey, ops);
    if (note.signatures.some((s) => s.keyName === note.origin && s.keyId === kid)) {
      candidates.push(k);
    }
  }
  if (candidates.length === 0) {
    return {
      reason:
        "the checkpoint carries no signature line for any key in the tenant's published key history",
    };
  }
  // A note can carry several signature lines (C2SP). Any one verifying
  // under a live key accepts; a revoked signer only fails the note when
  // no live key verifies — order in the history must not matter.
  let revokedReason: string | undefined;
  for (const k of candidates) {
    const v = await verifyCheckpointNoteImpl(noteText, k.publicKey, ops);
    if (!v.ok) continue;
    if (k.revokedAt === null) return { note };
    revokedReason = `the checkpoint is signed by a key revoked at ${k.revokedAt}; checkpoints signed with it are not reliable`;
  }
  if (revokedReason !== undefined) return { reason: revokedReason };
  return { reason: "the checkpoint signature does not verify against the tenant's published key" };
}

/**
 * The shared RFC 3161 anchor decision (receipt spec 9 step 8) for
 * `unsigned.timestampAnchor` and a proof bundle's anchor. The served
 * hashedMessage must match the hash the anchor should cover — checked
 * before any trust decision, because a mismatched imprint is
 * inconsistent evidence, not merely unverifiable evidence. With no
 * caller-supplied trust anchors a stub anchor still fails by default
 * and warns under allowStubAnchor, and a non-stub anchor is reported
 * as present-but-unverified. With anchors the token itself is verified
 * offline: imprint, CMS signature, and a chain to a supplied anchor.
 */
async function verifyAnchorImpl(
  anchor: unknown,
  expectedHash: string,
  opts: VerifyOpts,
  tsEngine: ICryptoEngine | undefined,
): Promise<VerifyResult> {
  const warnings: string[] = [];
  const parsedAnchor = timestampAnchorSchema.safeParse(anchor);
  if (!parsedAnchor.success) {
    return fail(
      `the timestamp anchor is malformed (${firstIssue(parsedAnchor.error)})`,
      [],
      "evidence",
    );
  }
  const a = parsedAnchor.data;
  if (a.hashedMessage !== expectedHash) {
    return fail(
      "the anchor's hashedMessage does not match the hash it should cover",
      [],
      "evidence",
    );
  }
  const anchors = opts.tsaAnchors ?? [];
  if (anchors.length === 0) {
    if (a.stub === true) {
      const note = "anchor is a stub, not an independent TSA";
      if (!opts.allowStubAnchor) return fail(note, [], "evidence");
      warnings.push(note);
      return { ...pass(warnings), anchor: "stub" };
    }
    warnings.push(
      "a timestamp anchor is present, but no TSA trust anchors were supplied to verify it against",
    );
    return { ...pass(warnings), anchor: "unverified" };
  }
  if (tsEngine === undefined) {
    return fail("timestamp anchor verification needs a pkijs crypto engine", warnings, "internal");
  }
  // Dynamic import: the pkijs CMS stack loads only when an anchor is
  // actually verified, so the /verify page bundle stays small.
  const { verifyTimestampTokenImpl } = await import("./timestamp");
  const v = await verifyTimestampTokenImpl(
    {
      token: a.token,
      expectedHash,
      trustAnchors: anchors,
      allowStub: opts.allowStubAnchor === true,
    },
    tsEngine,
  );
  if (!v.ok) return fail(`the timestamp anchor is invalid: ${v.reason}`, warnings, "evidence");
  if (v.stub) warnings.push("anchor is a stub, not an independent TSA");
  if (v.stub !== (a.stub === true)) {
    warnings.push("the anchor's stub flag does not match the TSA it verifies against");
  }
  return { ...pass(warnings), anchor: v.stub ? "stub" : "verified" };
}

/**
 * The receipt spec 7 `unsigned.checkpoint` member (the same pair travels in
 * a proof bundle): an RFC 6962 inclusion proof and the signed
 * tlog-checkpoint note it proves against. The leaf hash is recomputed
 * from the caller-supplied digest, the audit path must lead to the
 * note's committed root, and the proof's claimed tree size and origin
 * must be the ones the note signed — the note is the size commitment
 * (receipt spec 5.1), so a proof that merely recomputes some root is not
 * evidence this leaf sat in this tree.
 */
export async function verifyLogCommitmentImpl(
  member: unknown,
  leafKind: MerkleLeafKind,
  leafDigest: string,
  history: KeyHistory,
  ops: ReceiptOps,
): Promise<VerifyResult> {
  const parsed = checkpointMemberSchema.safeParse(member);
  if (!parsed.success) {
    return fail(`unsigned.checkpoint is malformed (${firstIssue(parsed.error)})`);
  }
  const proof = parsed.data.inclusionProof;
  if (proof.leafKind !== leafKind) {
    return fail(
      `the inclusion proof is for a ${proof.leafKind} leaf, not the ${leafKind} under check`,
    );
  }
  const nv = await verifyNoteAgainstHistory(parsed.data.checkpoint, history, ops);
  if (nv.note === undefined) return fail(nv.reason ?? "the checkpoint did not verify");
  const note = nv.note;
  if (proof.logOrigin !== note.origin) {
    return fail("the inclusion proof's log origin does not match the checkpoint's");
  }
  if (proof.treeSize !== note.treeSize) {
    return fail("the inclusion proof's tree size does not match the checkpoint's committed size");
  }
  const leafHash = await merkleLeafHash(leafKind, leafDigest, ops);
  const root = await rootFromInclusionProof(proof.index, note.treeSize, leafHash, proof.path, ops);
  if (root === null) {
    return fail("the inclusion proof is malformed for the checkpoint's tree");
  }
  if (bytesToHex(root) !== note.rootHash) {
    return fail("the inclusion proof does not lead to the checkpoint's committed root");
  }
  return pass();
}

async function signatureValid(
  doc: object,
  publicKeyHex: string,
  signatureHex: string,
  ops: ReceiptOps,
): Promise<boolean> {
  try {
    return await ops.ed25519Verify(
      ed25519SpkiDer(publicKeyHex),
      await signingInputHash(doc, ops),
      hexToBytes(signatureHex, "signature"),
    );
  } catch {
    return false;
  }
}

/**
 * M7.15 revocation rescue (receipt spec section 5). A receipt
 * signed by a later-revoked key is accepted only when ALL of:
 *   (a) an inclusion proof carries the receipt hash into a checkpoint
 *       note `C_old` signed by the receipt's own revoked key;
 *   (b) a consistency proof links `C_old` to a checkpoint signed by a
 *       currently valid key. The uncompromised key vouches that
 *       `C_old` is real log history, not a forgery minted with the
 *       leaked key (a leaked key can get a genuine TSA token, so an
 *       anchored forged checkpoint alone is not enough);
 *   (c) `C_old` carries a verified non-stub anchor whose genTime
 *       precedes `revokedAt` (stub only under allowStubAnchor).
 * Threat model (SECURITY.md): a leaked signing key without database
 * write access. A database compromise is out of scope.
 */
async function verifyRevocationRescue(
  r: Receipt,
  receiptHash: string,
  key: HistoryKey,
  history: KeyHistory,
  opts: VerifyOpts,
  ops: ReceiptOps,
  tsEngine: ICryptoEngine | undefined,
): Promise<VerifyResult> {
  const warnings: string[] = [];
  if (!(await signatureValid(r, key.publicKey, r.signature, ops))) {
    return fail("the signature does not verify under the revoked key it names");
  }
  const member = r.unsigned?.revocationRescue;
  if (member === null || member === undefined) {
    return fail("no unsigned.revocationRescue evidence was supplied");
  }
  const parsed = revocationRescueMemberSchema.safeParse(member);
  if (!parsed.success) {
    return fail(`unsigned.revocationRescue is malformed (${firstIssue(parsed.error)})`);
  }
  const m = parsed.data;

  // (a) C_old parses, claims this tenant's log, carries a signature
  // line for the receipt's own revoked key, and verifies under it.
  let oldNote: CheckpointNote;
  try {
    oldNote = parseCheckpointNote(m.checkpoint);
  } catch (e) {
    return fail(
      `the rescue checkpoint is not a valid tlog-checkpoint note (${e instanceof Error ? e.message : "malformed"})`,
    );
  }
  if (oldNote.origin !== logOriginFor(history.tenantId)) {
    return fail("the rescue checkpoint's log origin does not match this tenant's transparency log");
  }
  const signerKid = await noteKeyId(oldNote.origin, key.publicKey, ops);
  if (!oldNote.signatures.some((s) => s.keyName === oldNote.origin && s.keyId === signerKid)) {
    return fail("the rescue checkpoint is not signed by the receipt's revoked key");
  }
  const oldSig = await verifyCheckpointNoteImpl(m.checkpoint, key.publicKey, ops);
  if (!oldSig.ok) {
    return fail(
      "the rescue checkpoint's signature does not verify under the receipt's revoked key",
    );
  }
  const proof = m.inclusionProof;
  if (proof.leafKind !== "receipt") {
    return fail("the rescue inclusion proof is not for a receipt leaf");
  }
  if (proof.logOrigin !== oldNote.origin) {
    return fail("the rescue inclusion proof's log origin does not match the checkpoint's");
  }
  if (proof.treeSize !== oldNote.treeSize) {
    return fail(
      "the rescue inclusion proof's tree size does not match the checkpoint's committed size",
    );
  }
  const leafHash = await merkleLeafHash("receipt", receiptHash, ops);
  const root = await rootFromInclusionProof(
    proof.index,
    oldNote.treeSize,
    leafHash,
    proof.path,
    ops,
  );
  if (root === null) {
    return fail("the rescue inclusion proof is malformed for the checkpoint's tree");
  }
  if (bytesToHex(root) !== oldNote.rootHash) {
    return fail("the rescue inclusion proof does not lead to the checkpoint's committed root");
  }

  // (b) The current valid key must vouch for C_old: a consistency proof
  // from it to a checkpoint that a non-revoked history key signs.
  if (m.consistency === null) {
    return fail(
      "the rescue evidence has no consistency proof to a checkpoint signed by a currently valid key; the old checkpoint could be a forgery minted with the leaked key",
    );
  }
  const c = m.consistency;
  const newNv = await verifyNoteAgainstHistory(c.newCheckpoint, history, ops);
  if (newNv.note === undefined) {
    return fail(`the consistency head: ${newNv.reason ?? "did not verify"}`);
  }
  const p = c.proof;
  if (oldNote.treeSize !== p.oldSize || oldNote.rootHash !== p.oldRoot) {
    return fail(
      "the consistency proof does not match the rescue checkpoint it claims to start from",
    );
  }
  if (newNv.note.treeSize !== p.newSize || newNv.note.rootHash !== p.newRoot) {
    return fail("the consistency proof does not match the head it claims to reach");
  }
  const consistent = await verifyConsistencyProof(
    {
      oldSize: p.oldSize,
      oldRoot: p.oldRoot,
      newSize: p.newSize,
      newRoot: p.newRoot,
      path: p.path,
    },
    ops,
  );
  if (!consistent) {
    return fail(
      "the consistency proof does not verify; the log between these checkpoints may have been rewritten or truncated",
    );
  }

  // (c) A verified non-stub anchor over C_old whose genTime precedes
  // the revocation. The anchor binds the note text, like every
  // checkpoint anchor in this system.
  if (m.timestampAnchor === null) {
    return fail(
      "the rescue checkpoint carries no timestamp anchor; presence in the log before the revocation cannot be established",
    );
  }
  const a = m.timestampAnchor;
  const expectedHash = bytesToHex(await ops.sha256(utf8(m.checkpoint)));
  if (a.hashedMessage !== expectedHash) {
    return fail("the rescue anchor's hashedMessage does not match the checkpoint it covers");
  }
  const anchors = opts.tsaAnchors ?? [];
  let genTime: string;
  let anchorStatus: VerifyResult["anchor"];
  if (anchors.length > 0) {
    if (tsEngine === undefined) {
      return fail("the rescue anchor needs a pkijs crypto engine", warnings);
    }
    const { verifyTimestampTokenImpl } = await import("./timestamp");
    const v = await verifyTimestampTokenImpl(
      {
        token: a.token,
        expectedHash,
        trustAnchors: anchors,
        allowStub: opts.allowStubAnchor === true,
      },
      tsEngine,
    );
    if (!v.ok) return fail(`the rescue anchor is invalid: ${v.reason}`, warnings);
    if (v.stub) warnings.push("anchor is a stub, not an independent TSA");
    genTime = v.genTime ?? a.genTime;
    anchorStatus = v.stub ? "stub" : "verified";
  } else if (a.stub === true) {
    if (!opts.allowStubAnchor) {
      return fail("the rescue anchor is a stub, not an independent TSA", warnings);
    }
    warnings.push("anchor is a stub, not an independent TSA");
    genTime = a.genTime;
    anchorStatus = "stub";
  } else {
    return fail(
      "the rescue anchor cannot be verified; no TSA trust anchors were supplied",
      warnings,
    );
  }
  if (Date.parse(genTime) >= Date.parse(key.revokedAt as string)) {
    return fail(
      "the rescue checkpoint's timestamp does not predate the key's revocation",
      warnings,
    );
  }
  return { ...pass(warnings), anchor: anchorStatus };
}

/**
 * Public verification of a receipt against a tenant key history, in the
 * order of the ShownForm receipt spec section 9: schema, key history, recomputed hash,
 * signature, anchor statement. Chain neighbours and events are checked by
 * verifyChainImpl and verifyEventImpl. Options: `allowStubAnchor` accepts a
 * stub timestamp anchor (it still warns that the anchor is not independent).
 */
export async function verifyReceiptImpl(
  receipt: unknown,
  keyHistory: unknown,
  opts: VerifyOpts,
  ops: ReceiptOps,
  tsEngine?: ICryptoEngine,
): Promise<VerifyResult> {
  const warnings: string[] = [];

  const parsed = receiptSchema.safeParse(receipt);
  if (!parsed.success) {
    return fail(
      `receipt is not a valid shownform-receipt/1 document (${firstIssue(parsed.error)})`,
      [],
      "document",
    );
  }
  const r = parsed.data;

  const history = keyHistorySchema.safeParse(keyHistory);
  if (!history.success) {
    return fail(
      `key history is not a valid shownform-key-history/1 document (${firstIssue(history.error)})`,
      [],
      "key-history",
    );
  }
  if (history.data.tenantId !== r.tenantId) {
    return fail(
      `the key history is for tenant ${history.data.tenantId}; the receipt is for tenant ${r.tenantId}`,
      [],
      "key-history",
    );
  }

  const { key, reason } = await findUsableKey(history.data, r.keyId, r.receivedAt, ops);

  let hash: string;
  try {
    hash = await computeReceiptHash(r, ops);
  } catch {
    // Schema-valid strings (e.g. a lone surrogate in consent.version)
    // can still fail JCS serialization — that is an invalid document,
    // not a verifier crash.
    return fail("the receipt body cannot be canonically serialized", warnings, "document");
  }
  if (r.unsigned?.receiptHash !== undefined && r.unsigned.receiptHash !== hash) {
    warnings.push(
      `unsigned.receiptHash ${r.unsigned.receiptHash} does not match the recomputed hash ${hash}; the recomputed value rules`,
    );
  }

  if (!key) {
    // M7.15: a revoked key is not automatically fatal. When the served
    // document carries unsigned.revocationRescue evidence, inclusion +
    // consistency + a pre-revocation anchor can still accept it.
    const revokedKey = history.data.keys.find((k) => k.keyId === r.keyId);
    const member = r.unsigned?.revocationRescue;
    if (
      revokedKey !== undefined &&
      revokedKey.revokedAt !== null &&
      member !== null &&
      member !== undefined
    ) {
      const rescue = await verifyRevocationRescue(
        r,
        hash,
        revokedKey,
        history.data,
        opts,
        ops,
        tsEngine,
      );
      if (rescue.ok) {
        warnings.push(...rescue.warnings);
        warnings.push(
          "key later revoked; receipt is in the log as attested by the current key; timestamp predates revocation",
        );
        return {
          ...pass(warnings),
          ...(rescue.anchor === undefined ? {} : { anchor: rescue.anchor }),
        };
      }
      return fail(
        `${reason}; the revocation-rescue evidence did not hold: ${rescue.reason}`,
        warnings,
        "key-history",
      );
    }
    return fail(reason ?? "no usable signing key", warnings, "key-history");
  }

  if (!(await signatureValid(r, key.publicKey, r.signature, ops))) {
    return fail("the signature does not verify against the published key", warnings, "document");
  }

  // Transparency-log commitment (receipt spec 9): a served
  // unsigned.checkpoint must prove this receipt's hash is a leaf of the
  // tree the note signs — recomputed offline, never trusted.
  const checkpointMember = r.unsigned?.checkpoint;
  if (checkpointMember !== null && checkpointMember !== undefined) {
    const lc = await verifyLogCommitmentImpl(checkpointMember, "receipt", hash, history.data, ops);
    if (!lc.ok) {
      return fail(lc.reason ?? "the checkpoint did not verify", warnings, "evidence");
    }
  }

  let anchorStatus: VerifyResult["anchor"];
  const anchor = r.unsigned?.timestampAnchor;
  if (anchor === null || anchor === undefined) {
    warnings.push("signed with the workspace key held by this software");
  } else {
    // The anchor binds the checkpoint note when one is served (spec
    // #60: anchors cover checkpoints, not receipts), else the receipt
    // hash itself.
    const expectedHash =
      checkpointMember !== null && checkpointMember !== undefined
        ? bytesToHex(await ops.sha256(utf8(checkpointMember.checkpoint)))
        : hash;
    const av = await verifyAnchorImpl(anchor, expectedHash, opts, tsEngine);
    warnings.push(...av.warnings);
    if (!av.ok) {
      return fail(av.reason ?? "the timestamp anchor is invalid", warnings, av.failure);
    }
    anchorStatus = av.anchor;
  }

  return { ...pass(warnings), ...(anchorStatus === undefined ? {} : { anchor: anchorStatus }) };
}

/**
 * The `/v1/receipts/:id/proof` document (`proofBundleViewSchema` — the
 * late-binding path): the inclusion proof and covering
 * checkpoint for one receipt hash, verified exactly like the served
 * `unsigned.checkpoint` member, plus the checkpoint's RFC 3161 anchor
 * when present. `receiptHash` must be the caller-recomputed hash of the
 * receipt under check — the bundle names no receipt, so the leaf
 * digest is the whole binding. All members null is the honest
 * pre-coverage answer: it passes with a note that the receipt is not
 * committed yet rather than failing.
 */
export async function verifyProofBundleImpl(
  bundle: unknown,
  receiptHash: string,
  keyHistory: unknown,
  opts: VerifyOpts,
  ops: ReceiptOps,
  tsEngine?: ICryptoEngine,
): Promise<VerifyResult> {
  const warnings: string[] = [];
  const parsed = proofBundleViewSchema.safeParse(bundle);
  if (!parsed.success) {
    return fail(`not a valid shownform-proof-bundle/1 document (${firstIssue(parsed.error)})`);
  }
  const history = keyHistorySchema.safeParse(keyHistory);
  if (!history.success) {
    return fail(
      `key history is not a valid shownform-key-history/1 document (${firstIssue(history.error)})`,
    );
  }
  const b = parsed.data;
  if (b.inclusionProof === null && b.checkpoint === null && b.timestampAnchor === null) {
    return pass([
      "the proof response carries no checkpoint evidence yet; the receipt is not committed to the published log",
    ]);
  }
  if (b.inclusionProof === null || b.checkpoint === null) {
    return fail(
      "the proof bundle is incomplete: the inclusion proof and its checkpoint must both be present or both be null",
      warnings,
    );
  }
  const lc = await verifyLogCommitmentImpl(
    { inclusionProof: b.inclusionProof, checkpoint: b.checkpoint },
    "receipt",
    receiptHash,
    history.data,
    ops,
  );
  if (!lc.ok) return fail(lc.reason ?? "the checkpoint did not verify", warnings);
  if (b.timestampAnchor !== null) {
    const expectedHash = bytesToHex(await ops.sha256(utf8(b.checkpoint)));
    const av = await verifyAnchorImpl(b.timestampAnchor, expectedHash, opts, tsEngine);
    warnings.push(...av.warnings);
    if (!av.ok) return fail(av.reason ?? "the timestamp anchor is invalid", warnings);
  }
  return pass(warnings);
}

/**
 * The `/v1/tenants/:id/checkpoint` document (`checkpointViewSchema`): the tenant's latest signed note — verified against the
 * key history exactly like a checkpoint member — plus, when the
 * `?from=` consistency block is present, the RFC 6962 §2.1.2 proof
 * between the two notes. Both notes must verify and the proof's
 * claimed sizes and roots must be the ones they signed, so a forked or
 * truncated history fails rather than merely looking odd. `mintedAt`
 * and `ageSeconds` are the operator's own report — surfaced for the
 * caller to display, never treated as verified.
 */
export async function verifyCheckpointViewImpl(
  view: unknown,
  keyHistory: unknown,
  ops: ReceiptOps,
): Promise<VerifyResult> {
  const warnings: string[] = [];
  const history = keyHistorySchema.safeParse(keyHistory);
  if (!history.success) {
    return fail(
      `key history is not a valid shownform-key-history/1 document (${firstIssue(history.error)})`,
    );
  }
  const parsed = checkpointViewSchema.safeParse(view);
  if (!parsed.success) {
    return fail(`not a valid shownform-checkpoint/1 document (${firstIssue(parsed.error)})`);
  }
  const v = parsed.data;
  if (v.logOrigin !== logOriginFor(history.data.tenantId)) {
    return fail(
      "the checkpoint document's log origin does not match this tenant's transparency log",
    );
  }
  if (v.checkpoint === null) {
    if (v.consistency !== undefined || v.mintedAt !== null || v.ageSeconds !== null) {
      return fail("the checkpoint document carries evidence but no checkpoint", warnings);
    }
    return pass(["no checkpoint has been minted for this log yet"]);
  }
  const nv = await verifyNoteAgainstHistory(v.checkpoint, history.data, ops);
  if (nv.note === undefined) return fail(nv.reason ?? "the checkpoint did not verify", warnings);
  if (v.consistency !== undefined) {
    const c = v.consistency;
    if (c.newCheckpoint !== v.checkpoint) {
      return fail(
        "the consistency proof's new checkpoint is not the served latest checkpoint",
        warnings,
      );
    }
    const oldNv = await verifyNoteAgainstHistory(c.oldCheckpoint, history.data, ops);
    if (oldNv.note === undefined) {
      return fail(`old checkpoint: ${oldNv.reason ?? "did not verify"}`, warnings);
    }
    const newNv = await verifyNoteAgainstHistory(c.newCheckpoint, history.data, ops);
    if (newNv.note === undefined) {
      return fail(`new checkpoint: ${newNv.reason ?? "did not verify"}`, warnings);
    }
    const p = c.proof;
    if (oldNv.note.treeSize !== p.oldSize || oldNv.note.rootHash !== p.oldRoot) {
      return fail(
        "the consistency proof does not match the old checkpoint it claims to start from",
        warnings,
      );
    }
    if (newNv.note.treeSize !== p.newSize || newNv.note.rootHash !== p.newRoot) {
      return fail(
        "the consistency proof does not match the new checkpoint it claims to reach",
        warnings,
      );
    }
    const consistent = await verifyConsistencyProof(
      {
        oldSize: p.oldSize,
        oldRoot: p.oldRoot,
        newSize: p.newSize,
        newRoot: p.newRoot,
        path: p.path,
      },
      ops,
    );
    if (!consistent) {
      return fail(
        "the consistency proof does not verify; the log between these checkpoints may have been rewritten or truncated",
        warnings,
      );
    }
  }
  return pass(warnings);
}

/**
 * Chain verification of a form's receipts ordered by `seq`
 * (the ShownForm receipt spec section 4): every receipt verifies against the key
 * history, the first has a null prevReceiptHash, each later receipt's
 * prevReceiptHash equals the recomputed hash of its predecessor, and all
 * share one formId and tenantId.
 */
export async function verifyChainImpl(
  receipts: unknown[],
  keyHistory: unknown,
  opts: VerifyOpts,
  ops: ReceiptOps,
  tsEngine?: ICryptoEngine,
): Promise<VerifyResult> {
  const warnings = new Set<string>();
  if (!Array.isArray(receipts) || receipts.length === 0) {
    return fail("a chain must contain at least one receipt");
  }

  const parsed: Receipt[] = [];
  for (const [i, raw] of receipts.entries()) {
    const v = await verifyReceiptImpl(raw, keyHistory, opts, ops, tsEngine);
    for (const w of v.warnings) warnings.add(w);
    if (!v.ok) return fail(`receipt ${i + 1} of ${receipts.length}: ${v.reason}`, [...warnings]);
    parsed.push(raw as Receipt);
  }

  const [head] = parsed;
  if (head === undefined) {
    return fail("a chain must contain at least one receipt", [...warnings]);
  }
  if (head.prevReceiptHash !== null) {
    return fail("the first receipt in the chain has a non-null prevReceiptHash", [...warnings]);
  }
  let prev = head;
  for (const [i, current] of parsed.entries()) {
    if (i === 0) continue;
    if (current.formId !== head.formId) {
      return fail(`receipt ${i + 1} has a different formId than the rest of the chain`, [
        ...warnings,
      ]);
    }
    if (current.tenantId !== head.tenantId) {
      return fail(`receipt ${i + 1} has a different tenantId than the rest of the chain`, [
        ...warnings,
      ]);
    }
    if (current.prevReceiptHash !== (await computeReceiptHash(prev, ops))) {
      return fail(
        `chain link broken: receipt ${i + 1}'s prevReceiptHash does not match the recomputed hash of receipt ${i}`,
        [...warnings],
      );
    }
    prev = current;
  }

  return pass([...warnings]);
}

/**
 * A shownform-range-export/1 pack's decoded documents (the zip reader's
 * output): the manifest, every segment receipt with its seq label, the
 * export-time head receipt when the chain continued past the segment,
 * and the parsed submissions.jsonl lines.
 * The manifest is signed by the tenant key covering `exportedAt`, so its
 * anchor, head and counts are falsifiable claims rather than pack data a
 * downloader could rewrite.
 */
export interface RangePackDocuments {
  manifest: unknown;
  receipts: { seq: number; receipt: unknown }[];
  /** The chain receipt at seq lastSegmentSeq+1, required when the chain
   *  continued past the exported segment. */
  successorReceipt?: { seq: number; receipt: unknown };
  jsonl: unknown[];
}

/**
 * Pack-chain verification: proves a date-range export
 * covers its claimed chain segment with nothing dropped. The segment is
 * contiguous by hash link from the anchor (or the chain root) through
 * the last in-range receipt; every segment receipt's signed receivedAt
 * decides whether it belongs in [from, to), and that set must equal the
 * JSONL set exactly — so a removed receipt fails on a broken link or a
 * dangling JSONL line. When the chain continued past the segment the
 * pack carries the receipt at lastSeq+1 — it must link, and its signed
 * receivedAt must be out of range, so trailing in-range receipts cannot
 * be dropped without a manifest claim that the successor's own signature
 * disproves. The manifest's head records where the tip stood at export
 * time; its hash is checked whenever the covered chain actually reaches
 * it. seq labels are pack data, not signed: they order the files and
 * check manifest consistency only; the hash links rule.
 */
export async function verifyPackImpl(
  pack: RangePackDocuments,
  keyHistory: unknown,
  opts: VerifyOpts,
  ops: ReceiptOps,
  tsEngine?: ICryptoEngine,
): Promise<VerifyResult> {
  const warnings = new Set<string>();
  const collect = (ws: string[]) => ws.forEach((w) => void warnings.add(w));

  const m = rangePackManifestSchema.safeParse(pack.manifest);
  if (!m.success) {
    return fail(
      `manifest is not a valid shownform-range-export/1 document (${firstIssue(m.error)})`,
    );
  }
  const manifest: RangePackManifest = m.data;
  if (!(manifest.from < manifest.to)) {
    return fail("the manifest's range is empty or inverted (from must precede to)");
  }

  // The manifest is operator-signed — anchor, head and counts are
  // falsifiable claims, not self-declared pack data (the signature member
  // sits outside the signing input, like a receipt's own).
  const history = keyHistorySchema.safeParse(keyHistory);
  if (!history.success) {
    return fail(
      `key history is not a valid shownform-key-history/1 document (${firstIssue(history.error)})`,
      [...warnings],
    );
  }
  if (history.data.tenantId !== manifest.tenantId) {
    return fail(
      `the key history is for tenant ${history.data.tenantId}; the manifest is for tenant ${manifest.tenantId}`,
      [...warnings],
    );
  }
  const { key: manifestKey, reason: manifestKeyReason } = await findUsableKey(
    history.data,
    manifest.signature.keyId,
    manifest.exportedAt,
    ops,
  );
  if (!manifestKey) {
    return fail(`manifest signature: ${manifestKeyReason ?? "no usable signing key"}`, [
      ...warnings,
    ]);
  }
  if (!(await signatureValid(manifest, manifestKey.publicKey, manifest.signature.signature, ops))) {
    return fail("the manifest signature does not verify against the tenant's published key", [
      ...warnings,
    ]);
  }

  // Verify each segment receipt and recompute its hash — the recomputed
  // value rules everywhere below.
  const seg: { seq: number; receipt: Receipt; hash: string }[] = [];
  for (const [i, entry] of pack.receipts.entries()) {
    const v = await verifyReceiptImpl(entry.receipt, keyHistory, opts, ops, tsEngine);
    collect(v.warnings);
    if (!v.ok)
      return fail(`receipt ${i + 1} of ${pack.receipts.length}: ${v.reason}`, [...warnings]);
    const receipt = entry.receipt as Receipt;
    if (receipt.formId !== manifest.formId || receipt.tenantId !== manifest.tenantId) {
      return fail(`receipt ${receipt.receiptId} is not for this export's form or tenant`, [
        ...warnings,
      ]);
    }
    let hash: string;
    try {
      hash = await computeReceiptHash(receipt, ops);
    } catch {
      return fail(`receipt ${receipt.receiptId} cannot be canonically serialized`, [...warnings]);
    }
    seg.push({ seq: entry.seq, receipt, hash });
  }
  seg.sort((a, b) => a.seq - b.seq);
  for (const [i, s] of seg.entries()) {
    if (i > 0 && s.seq === (seg[i - 1] as { seq: number }).seq) {
      return fail(`two pack receipts claim chain position ${s.seq}`, [...warnings]);
    }
  }
  if (seg.length !== manifest.counts.receipts) {
    return fail(
      `the pack holds ${seg.length} segment receipts but the manifest claims ${manifest.counts.receipts}`,
      [...warnings],
    );
  }

  // Anchor and links: the covered segment is contiguous by hash.
  if (seg.length === 0 && manifest.anchor !== null) {
    return fail("the manifest names an anchor but the pack has no segment receipts", [...warnings]);
  }
  if (seg.length > 0) {
    const first = seg[0] as (typeof seg)[number];
    if (manifest.anchor === null) {
      if (first.receipt.prevReceiptHash !== null) {
        return fail(
          "the first receipt in the pack has a non-null prevReceiptHash but the manifest declares no anchor",
          [...warnings],
        );
      }
    } else {
      if (first.hash !== manifest.anchor.receiptHash) {
        return fail("the anchor receipt does not match the manifest's anchor hash", [...warnings]);
      }
      if (first.seq !== manifest.anchor.seq) {
        return fail("the anchor receipt's position does not match the manifest", [...warnings]);
      }
      // The anchor is "the receipt immediately before the range": an
      // honest export's anchor can never itself be in range (it would be
      // an in-range receipt, not the anchor) — so an in-range anchor is
      // a re-anchored segment with in-range receipts cut off the front.
      if (manifest.from <= first.receipt.receivedAt && first.receipt.receivedAt < manifest.to) {
        return fail("the anchor receipt's receivedAt falls inside the exported range", [
          ...warnings,
        ]);
      }
    }
    for (const [i, s] of seg.entries()) {
      if (i === 0) continue;
      if (s.receipt.prevReceiptHash !== (seg[i - 1] as { hash: string }).hash) {
        return fail(
          `chain link broken: the receipt at position ${s.seq}'s prevReceiptHash does not match the recomputed hash of the receipt before it`,
          [...warnings],
        );
      }
    }
  }

  // The export-time chain head: the segment's last receipt is the tip
  // iff its hash equals headHash; a head beyond the segment needs the
  // enclosed head receipt to check the manifest against.
  const last = seg.at(-1);
  const lastSeq = last?.seq ?? 0;
  if (manifest.head === null) {
    if (seg.length > 0 || pack.successorReceipt !== undefined) {
      return fail("the manifest declares no chain head but the pack carries receipts", [
        ...warnings,
      ]);
    }
  } else {
    if (manifest.head.seq < lastSeq) {
      return fail("the manifest's chain head predates the exported segment", [...warnings]);
    }
    const headIsTip = manifest.head.seq === lastSeq && last !== undefined;
    if (headIsTip) {
      if (last.hash !== manifest.head.headHash) {
        return fail("the segment's last receipt is not the manifest's chain head", [...warnings]);
      }
      if (pack.successorReceipt !== undefined) {
        return fail("the pack carries a successor receipt inside the covered segment", [
          ...warnings,
        ]);
      }
    } else {
      // The pack must ship the receipt at seq lastSeq+1 — the segment's
      // immediate successor, out of range by construction. Dropping
      // trailing in-range receipts cannot hide: the next real receipt
      // either sits in range (caught below) or isn't at lastSeq+1.
      if (pack.successorReceipt === undefined) {
        return fail(
          "the chain continued past the export but the pack carries no successor receipt",
          [...warnings],
        );
      }
      const hv = await verifyReceiptImpl(
        pack.successorReceipt.receipt,
        keyHistory,
        opts,
        ops,
        tsEngine,
      );
      collect(hv.warnings);
      if (!hv.ok) return fail(`successor receipt: ${hv.reason}`, [...warnings]);
      const next = pack.successorReceipt.receipt as Receipt;
      if (next.formId !== manifest.formId || next.tenantId !== manifest.tenantId) {
        return fail("the successor receipt is not for this export's form or tenant", [...warnings]);
      }
      if (pack.successorReceipt.seq !== lastSeq + 1) {
        return fail("the successor receipt is not at the position immediately after the segment", [
          ...warnings,
        ]);
      }
      if (last !== undefined && next.prevReceiptHash !== last.hash) {
        return fail("the successor receipt does not link to the segment's last receipt", [
          ...warnings,
        ]);
      }
      if (last === undefined && next.prevReceiptHash !== null) {
        return fail("the successor receipt does not start at the chain root", [...warnings]);
      }
      if (manifest.from <= next.receivedAt && next.receivedAt < manifest.to) {
        return fail(
          "the successor receipt's receivedAt falls inside the exported range — an in-range submission was left out of the segment",
          [...warnings],
        );
      }
      if (manifest.head.seq === lastSeq + 1) {
        // The successor is the tip itself — its hash pins headHash.
        let nextHash: string;
        try {
          nextHash = await computeReceiptHash(next, ops);
        } catch {
          return fail("the successor receipt cannot be canonically serialized", [...warnings]);
        }
        if (nextHash !== manifest.head.headHash) {
          return fail("the successor receipt does not match the manifest's chain head hash", [
            ...warnings,
          ]);
        }
      } else {
        warnings.add(
          `the form's chain continued to position ${manifest.head.seq} beyond this export`,
        );
      }
    }
  }

  // In-range completeness: every segment receipt whose signed
  // receivedAt sits in [from, to) must carry a JSONL line, and every
  // JSONL line must be an in-range segment receipt — nothing in range
  // can be silently dropped, nothing out of range can be slipped in.
  const jsonlIds = new Map<string, { seq: number; receiptHash: string }>();
  let redacted = 0;
  for (const [i, line] of pack.jsonl.entries()) {
    if (
      typeof line !== "object" ||
      line === null ||
      (line as { spec?: unknown }).spec !== "shownform-export/1"
    ) {
      return fail(`submissions.jsonl line ${i + 1} is not a shownform-export/1 pack`, [
        ...warnings,
      ]);
    }
    const l = line as {
      receiptId: string;
      receiptHash: string;
      seq: number;
      redacted: boolean;
      submissionId: string;
      receivedAt: string;
      formId: string;
      tenantId: string;
      payloadObject: unknown;
      consentText: unknown;
      events?: unknown[];
      receipt: unknown;
    };
    const lv = await verifyReceiptImpl(l.receipt, keyHistory, opts, ops, tsEngine);
    collect(lv.warnings);
    if (!lv.ok) return fail(`submissions.jsonl line ${i + 1}: ${lv.reason}`, [...warnings]);
    let lineHash: string;
    try {
      lineHash = await computeReceiptHash(l.receipt as Receipt, ops);
    } catch {
      return fail(`submissions.jsonl line ${i + 1} cannot be canonically serialized`, [
        ...warnings,
      ]);
    }
    if (lineHash !== l.receiptHash || l.receiptId !== (l.receipt as Receipt).receiptId) {
      return fail(
        `submissions.jsonl line ${i + 1}'s declared receipt does not match its signed body`,
        [...warnings],
      );
    }
    const lr = l.receipt as Receipt;
    if (
      l.submissionId !== lr.submissionId ||
      l.receivedAt !== lr.receivedAt ||
      l.formId !== lr.formId ||
      l.tenantId !== lr.tenantId
    ) {
      return fail(`submissions.jsonl line ${i + 1}'s fields do not match its signed receipt`, [
        ...warnings,
      ]);
    }
    if (l.redacted === true && (l.payloadObject !== null || l.consentText !== null)) {
      return fail(
        `submissions.jsonl line ${i + 1} claims redaction but still carries payload data`,
        [...warnings],
      );
    }
    for (const [j, ev] of (l.events ?? []).entries()) {
      const evv = await verifyEventImpl(ev, l.receipt, keyHistory, ops);
      collect(evv.warnings);
      if (!evv.ok) {
        return fail(`submissions.jsonl line ${i + 1} event ${j + 1}: ${evv.reason}`, [...warnings]);
      }
    }
    if (jsonlIds.has(l.receiptId)) {
      return fail(`submissions.jsonl lists receipt ${l.receiptId} twice`, [...warnings]);
    }
    jsonlIds.set(l.receiptId, { seq: l.seq, receiptHash: l.receiptHash });
    if (l.redacted === true) redacted++;
  }

  let inRange = 0;
  for (const s of seg) {
    const inside = manifest.from <= s.receipt.receivedAt && s.receipt.receivedAt < manifest.to;
    const line = jsonlIds.get(s.receipt.receiptId);
    if (inside) {
      inRange++;
      if (line === undefined) {
        return fail(
          `in-range receipt ${s.receipt.receiptId} (position ${s.seq}) has no submissions.jsonl line`,
          [...warnings],
        );
      }
      if (line.seq !== s.seq || line.receiptHash !== s.hash) {
        return fail(
          `submissions.jsonl's entry for ${s.receipt.receiptId} does not match the pack`,
          [...warnings],
        );
      }
      jsonlIds.delete(s.receipt.receiptId);
    } else if (line !== undefined) {
      return fail(
        `submissions.jsonl lists out-of-range receipt ${s.receipt.receiptId} as an export`,
        [...warnings],
      );
    }
  }
  for (const id of jsonlIds.keys()) {
    return fail(`submissions.jsonl receipt ${id} is not in the pack's chain segment`, [
      ...warnings,
    ]);
  }
  if (inRange !== manifest.counts.inRange) {
    return fail(
      `the pack holds ${inRange} in-range receipts but the manifest claims ${manifest.counts.inRange}`,
      [...warnings],
    );
  }
  if (redacted !== manifest.counts.redacted) {
    return fail(
      `the pack holds ${redacted} redacted exports but the manifest claims ${manifest.counts.redacted}`,
      [...warnings],
    );
  }

  return pass([...warnings]);
}

/**
 * Request-signature attestation re-verification: given the
 * kit's payloadObject and mac_key plus the receipt's actor.attestation,
 * independently prove that the committed requestSignature evidence is
 * genuine and that the public attestation is its faithful projection.
 * The caller runs this after the payloadHash check — evidence inside the
 * payload is already what the server committed; this proves the server
 * committed a real, verified signature rather than a bare claim.
 *
 * Both-absent is a pass (unsigned submission). Exactly-one-present is a
 * fail: the receipt's claim and the committed evidence must agree.
 */
export async function verifyRequestSignatureImpl(
  payloadObject: Record<string, unknown>,
  macKey: string,
  attestation: Receipt["actor"]["attestation"],
  ops: ReceiptOps,
): Promise<VerifyResult> {
  const raw = payloadObject.requestSignature;
  if (attestation === undefined) {
    return raw === undefined
      ? pass()
      : fail("the payload carries request-signature evidence but the receipt claims none");
  }
  if (raw === undefined) {
    return fail("the receipt claims a signature attestation but the payload has none");
  }
  const ev = requestSignatureSchema.safeParse(raw);
  if (!ev.success) {
    return fail(`the request-signature evidence is malformed (${firstIssue(ev.error)})`);
  }
  const e = ev.data;

  if (attestation.keyThumbprint !== e.keyThumbprint) {
    return fail("the attestation's key thumbprint does not match the evidence");
  }
  if ((await jwkThumbprint(e.agentJwk, ops)) !== e.keyThumbprint) {
    return fail("the agent JWK does not match its claimed thumbprint");
  }

  let entries: ReturnType<typeof parseSignatureInput>;
  let signatures: Map<string, Uint8Array>;
  try {
    entries = parseSignatureInput(e.signatureInput);
    signatures = parseSignatureHeader(e.signature);
  } catch {
    return fail("the recorded Signature and Signature-Input fields do not parse");
  }
  const entry = entries.find((en) => en.label === e.label);
  if (entry === undefined) {
    return fail(`the Signature-Input field has no "${e.label}" member`);
  }
  const signature = signatures.get(e.label);
  if (signature === undefined) {
    return fail(`the Signature field has no "${e.label}" member`);
  }

  // The recorded verdict parameters must agree with the raw fields —
  // otherwise someone edited the evidence after verification.
  const params = new Map(entry.params.map((p) => [p.key, p.value]));
  const text = (k: string) => {
    const v = params.get(k);
    return v?.kind === "str" || v?.kind === "token" ? v.value : null;
  };
  const int = (k: string) => {
    const v = params.get(k);
    return v?.kind === "int" ? v.value : null;
  };
  if (text("keyid") !== e.keyThumbprint) {
    return fail("the Signature-Input keyid does not match the claimed thumbprint");
  }
  if (int("created") !== e.created || int("expires") !== e.expires) {
    return fail("the recorded validity window does not match the signature parameters");
  }
  if (e.expires <= e.created || e.expires - e.created > MAX_SIGNATURE_LIFETIME_SECONDS) {
    return fail("the recorded validity window exceeds the signature policy");
  }
  const verifiedAt = Math.floor(Date.parse(e.verifiedAt) / 1000);
  if (!Number.isFinite(verifiedAt) || verifiedAt < e.created || verifiedAt > e.expires) {
    return fail("the recorded verification time is outside the signature's validity window");
  }
  const missing = REQUIRED_COVERED_COMPONENTS.find(
    (r) => !entry.components.some((c) => c.name === r),
  );
  if (missing !== undefined) {
    return fail(`the recorded signature does not cover ${missing}`);
  }

  // The committed signature base must be the exact base the covered list
  // and signature parameters produce — this is what the signature covers.
  const names = e.coveredComponents.map((c) => c.name);
  const inputNames = entry.components.map((c) => c.name);
  if (names.length !== inputNames.length || names.some((n, i) => n !== inputNames[i])) {
    return fail("the covered component list does not match the Signature-Input field");
  }
  const rebuilt = [
    ...e.coveredComponents.map((c) => `"${c.name}": ${c.value}`),
    `"@signature-params": ${serializeSignatureParams(entry)}`,
  ].join("\n");
  if (rebuilt !== e.signatureBase) {
    return fail("the recorded signature base does not rebuild from the evidence");
  }

  const publicKey = jwkPublicKeyBytes(e.agentJwk);
  if (publicKey === null) {
    return fail("the agent JWK does not decode to an Ed25519 public key");
  }
  let valid = false;
  try {
    valid = await ops.ed25519Verify(ed25519SpkiDer(publicKey), utf8(e.signatureBase), signature);
  } catch {
    valid = false;
  }
  if (!valid) {
    return fail("the recorded request signature does not verify");
  }

  // The public attestation must be exactly what this evidence derives —
  // same thumbprint, sanitized agent, same time, same HMAC commitment.
  const expected = await deriveAttestation(e, macKey, ops);
  if (
    attestation.method !== expected.method ||
    attestation.signatureAgent !== expected.signatureAgent ||
    attestation.verifiedAt !== expected.verifiedAt ||
    attestation.signatureBaseHash !== expected.signatureBaseHash
  ) {
    return fail("the attestation does not match the committed evidence");
  }
  return pass();
}

/**
 * Verifies a shownform-event/1 record against the receipt it accompanies
 * and the tenant key history (the ShownForm receipt spec section 9 step 6): the event
 * schema, its linkage to the receipt (receiptId, recomputed receiptHash,
 * tenantId, formId), the key rules, and the Ed25519 signature.
 */
export async function verifyEventImpl(
  event: unknown,
  receipt: unknown,
  keyHistory: unknown,
  ops: ReceiptOps,
): Promise<VerifyResult> {
  const warnings: string[] = [];

  const parsed = eventSchema.safeParse(event);
  if (!parsed.success) {
    return fail(`event is not a valid shownform-event/1 document (${firstIssue(parsed.error)})`);
  }
  const e = parsed.data;

  const receiptParsed = receiptSchema.safeParse(receipt);
  if (!receiptParsed.success) {
    return fail("the accompanying receipt is not a valid shownform-receipt/1 document");
  }
  const r = receiptParsed.data;

  if (e.receiptId !== r.receiptId) {
    return fail(`the event's receiptId ${e.receiptId} does not match the receipt's ${r.receiptId}`);
  }
  let hash: string;
  try {
    hash = await computeReceiptHash(r, ops);
  } catch {
    return fail("the receipt body cannot be canonically serialized");
  }
  if (e.receiptHash !== hash) {
    return fail("the event's receiptHash does not match the recomputed hash of the receipt");
  }
  if (e.tenantId !== r.tenantId || e.formId !== r.formId) {
    return fail("the event's tenantId or formId does not match the receipt's");
  }

  const history = keyHistorySchema.safeParse(keyHistory);
  if (!history.success) {
    return fail(
      `key history is not a valid shownform-key-history/1 document (${firstIssue(history.error)})`,
    );
  }
  if (history.data.tenantId !== e.tenantId) {
    return fail(
      `the key history is for tenant ${history.data.tenantId}; the event is for tenant ${e.tenantId}`,
    );
  }

  const { key, reason } = await findUsableKey(history.data, e.keyId, e.at, ops);
  if (!key) return fail(reason ?? "no usable signing key");

  if (!(await signatureValid(e, key.publicKey, e.signature, ops))) {
    return fail("the event signature does not verify against the published key");
  }

  return pass(warnings);
}

/**
 * The erased-rendering line shared by the CLI and the hosted verifier
 * pages: `payload erased at <at> (reason: <reason>)` from
 * a `payload.erased` event, or null for any other document. Render only
 * after the event has verified; an erased marker never implies the
 * evidence is gone, so the line states time and reason and nothing
 * more.
 */
export function erasedEventLine(event: unknown): string | null {
  const parsed = eventSchema.safeParse(event);
  if (!parsed.success || parsed.data.type !== "payload.erased") return null;
  return `payload erased at ${parsed.data.at} (reason: ${parsed.data.data.reason})`;
}

/**
 * The acknowledgment line shared by the CLI and the hosted verifier:
 * `acknowledged by a workspace member (<role>) at <at>`
 * from an `owner.acknowledged` event, or null for any other document.
 * Render only after the event has verified — the line reports who
 * looked (role, not identity) and when, nothing more.
 */
export function acknowledgedEventLine(event: unknown): string | null {
  const parsed = eventSchema.safeParse(event);
  if (!parsed.success || parsed.data.type !== "owner.acknowledged") return null;
  return `acknowledged by a workspace member (${parsed.data.data.role}) at ${parsed.data.at}`;
}
