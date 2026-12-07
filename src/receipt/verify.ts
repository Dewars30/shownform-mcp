// Node-bound verifier API — the same checks as the browser build, run on
// node:crypto. The logic lives in verify-core.ts, parameterized by
// ReceiptOps; the browser entry (web.ts) binds it to WebCrypto instead.

import { webcrypto } from "node:crypto";
import { CryptoEngine, type ICryptoEngine } from "pkijs";
import { verifyCheckpointNoteImpl } from "./note";
import { nodeOps } from "./ops-node";
import type { Receipt } from "./schema";
import {
  type TimestampVerifyResult,
  type VerifyTimestampTokenInput,
  verifyTimestampTokenImpl,
} from "./timestamp";
import type { VerifyOpts, VerifyResult } from "./verify-core";
import {
  type RangePackDocuments,
  verifyChainImpl,
  verifyCheckpointViewImpl,
  verifyEventImpl,
  verifyPackImpl,
  verifyProofBundleImpl,
  verifyReceiptImpl,
  verifyRequestSignatureImpl,
} from "./verify-core";

export type { RangePackDocuments, VerifyFailure, VerifyResult } from "./verify-core";

/** the ShownForm receipt spec section 9: schema, key history, hash, signature, anchor. */
export function verifyReceipt(
  receipt: unknown,
  keyHistory: unknown,
  opts: VerifyOpts = {},
): Promise<VerifyResult> {
  return verifyReceiptImpl(receipt, keyHistory, opts, nodeOps, nodeTsEngine());
}

/** Chain verification of a form's receipts ordered by `seq` (receipt spec 4). */
export function verifyChain(
  receipts: unknown[],
  keyHistory: unknown,
  opts: VerifyOpts = {},
): Promise<VerifyResult> {
  return verifyChainImpl(receipts, keyHistory, opts, nodeOps, nodeTsEngine());
}

/** shownform-range-export/1 pack completeness (receipt spec 4). */
export function verifyPack(
  pack: RangePackDocuments,
  keyHistory: unknown,
  opts: VerifyOpts = {},
): Promise<VerifyResult> {
  return verifyPackImpl(pack, keyHistory, opts, nodeOps, nodeTsEngine());
}

/**
 * The `/v1/receipts/:id/proof` document against the recomputed hash of
 * the receipt under check (receipt spec 9): inclusion proof to
 * the checkpoint's committed root, note signature against the key
 * history, and the checkpoint's RFC 3161 anchor when present.
 */
export function verifyProofBundle(
  bundle: unknown,
  receiptHash: string,
  keyHistory: unknown,
  opts: VerifyOpts = {},
): Promise<VerifyResult> {
  return verifyProofBundleImpl(bundle, receiptHash, keyHistory, opts, nodeOps, nodeTsEngine());
}

/**
 * The `/v1/tenants/:id/checkpoint` document against the tenant's key
 * history (receipt spec 9): the latest note's signature and log
 * origin, and the `?from=` consistency proof between the two enclosed
 * notes when present.
 */
export function verifyCheckpointView(view: unknown, keyHistory: unknown): Promise<VerifyResult> {
  return verifyCheckpointViewImpl(view, keyHistory, nodeOps);
}

/** shownform-event/1 against its accompanying receipt and the key history. */
export function verifyEvent(
  event: unknown,
  receipt: unknown,
  keyHistory: unknown,
): Promise<VerifyResult> {
  return verifyEventImpl(event, receipt, keyHistory, nodeOps);
}

/**
 * Kit-level attestation check: the kit's committed
 * requestSignature evidence re-verifies cryptographically and the
 * receipt's actor.attestation is its faithful projection under macKey.
 */
export function verifyRequestSignature(
  payloadObject: Record<string, unknown>,
  macKey: string,
  attestation: Receipt["actor"]["attestation"],
): Promise<VerifyResult> {
  return verifyRequestSignatureImpl(payloadObject, macKey, attestation, nodeOps);
}

/**
 * C2SP tlog-checkpoint note against the log's Ed25519 public key
 * (receipt spec 5.1): strict format parse, the origin-named
 * signature line's key-ID binding, then Ed25519 over the note text.
 */
export function verifyCheckpointNote(
  note: string,
  publicKey: Uint8Array | string,
): Promise<VerifyResult> {
  return verifyCheckpointNoteImpl(note, publicKey, nodeOps);
}

// Lazily built: a local engine instance on node:crypto's WebCrypto.
// The global pkijs engine is never set — see timestamp.ts.
let tsEngine: ICryptoEngine | undefined;
function nodeTsEngine(): ICryptoEngine {
  tsEngine ??= new CryptoEngine({ name: "shownform-node", crypto: webcrypto as Crypto });
  return tsEngine;
}

/**
 * RFC 3161 TimeStampToken check (receipt spec 9 step 8). Passes
 * only when the signer chains to a caller-supplied trust anchor.
 */
export function verifyTimestampToken(
  input: VerifyTimestampTokenInput,
): Promise<TimestampVerifyResult> {
  return verifyTimestampTokenImpl(input, nodeTsEngine());
}
