import { z } from "zod";

import { hasControlChar, MAX_NOTE_CHARS } from "./ops";

// Shared primitives for the shownform document formats (the ShownForm receipt spec).
const ulid = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/);
const hex64 = z.string().regex(/^[0-9a-f]{64}$/);
const hex128 = z.string().regex(/^[0-9a-f]{128}$/);
const keyId = z.string().regex(/^sfk_[0-9a-f]{16}$/);
const signature = hex128;
const signatureAlg = z.literal("Ed25519");
const hashAlg = z.literal("HMAC-SHA256");

// RFC 3339, UTC, millisecond precision, Z suffix (new Date().toISOString()).
const timestamp = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
  .refine((s) => !Number.isNaN(Date.parse(s)), { message: "invalid date" });

const actorSchema = z
  .strictObject({
    type: z.enum(["human", "ai"]),
    channel: z.enum(["html", "api"]),
    id: z.string().nullable(),
    attestation: z
      .strictObject({
        method: z.literal("http-message-signatures"),
        keyThumbprint: hex64,
        signatureAgent: z
          .string()
          .regex(/^https:\/\/\S+$/)
          .nullable(),
        verifiedAt: timestamp,
        // HMAC-SHA256(mac_key, signatureBase): binds the attestation to
        // the payload's mac_key without storing the base itself (ticket
        // #46; the base rides inside payloadObject.requestSignature).
        signatureBaseHash: hex64,
      })
      .optional(),
  })
  .superRefine((actor, ctx) => {
    if (actor.channel === "html" && actor.id !== null) {
      ctx.addIssue({ code: "custom", message: "html channel submissions carry id: null" });
    }
    if (actor.channel === "api" && !/^(sfa_[0-9a-f]{8}|user:.+)$/.test(actor.id ?? "")) {
      ctx.addIssue({
        code: "custom",
        message: "api channel id is the agent key prefix or user:<userId>",
      });
    }
    if (actor.attestation !== undefined && !(actor.type === "ai" && actor.channel === "api")) {
      ctx.addIssue({
        code: "custom",
        message: "attestation only exists on a verified signed agent (ai/api) submission",
      });
    }
  });

const consentSchema = z.discriminatedUnion("present", [
  z.strictObject({ present: z.literal(false) }),
  z.strictObject({
    present: z.literal(true),
    textHash: hex64,
    version: z.string().max(128).nullable(),
    source: z.enum(["submitted", "registered", "resolved"]),
    hashAlg,
  }),
]);

const notificationDetail = z.enum(["timeout", "rejected", "error"]).nullable();
const eventNotificationDetail = z.enum(["timeout", "rejected", "error", "unknown"]).nullable();

const notificationEntrySchema = z.strictObject({
  // Owner notifications attempted before signing. Webhooks are never here;
  // they are shownform-event/1 records (the ShownForm receipt spec section 6.2).
  channel: z.enum(["email", "local-file"]),
  destinationFingerprint: hex64,
  accepted: z.boolean(),
  provider: z.string(),
  providerResponseCode: z.string().nullable(),
  detail: notificationDetail,
  at: timestamp,
});

export const receiptSchema = z.strictObject({
  spec: z.literal("shownform-receipt/1"),
  receiptId: ulid,
  submissionId: ulid,
  formId: ulid,
  tenantId: ulid,
  receivedAt: timestamp,
  actor: actorSchema,
  payloadHash: hex64,
  payloadHashAlg: hashAlg,
  consent: consentSchema,
  notification: z.array(notificationEntrySchema),
  prevReceiptHash: hex64.nullable(),
  keyId,
  signatureAlg,
  signature,
  unsigned: z
    .object({
      receiptHash: hex64.optional(),
      redacted: z.boolean().optional(),
      timestampAnchor: z.record(z.string(), z.unknown()).nullable().optional(),
      checkpoint: z
        .lazy(() => checkpointMemberSchema)
        .nullable()
        .optional(),
      revocationRescue: z
        .lazy(() => revocationRescueMemberSchema)
        .nullable()
        .optional(),
    })
    .optional(),
});

export type Receipt = z.infer<typeof receiptSchema>;

/**
 * The date-range pack's manifest: the unsigned index the
 * verifier checks the signed contents against — which receipt anchors
 * the covered segment, where the form's chain stood at export time, and
 * the [from, to) window every in-range receipt's receivedAt must sit in.
 * `to` is exclusive.
 */
export const rangePackManifestSchema = z.strictObject({
  spec: z.literal("shownform-range-export/1"),
  formId: ulid,
  tenantId: ulid,
  from: timestamp,
  to: timestamp,
  exportedAt: timestamp,
  anchor: z.strictObject({ seq: z.number().int().positive(), receiptHash: hex64 }).nullable(),
  head: z.strictObject({ seq: z.number().int().nonnegative(), headHash: hex64 }).nullable(),
  counts: z.strictObject({
    receipts: z.number().int().nonnegative(),
    inRange: z.number().int().nonnegative(),
    redacted: z.number().int().nonnegative(),
  }),
  // Signed by the tenant key covering exportedAt — the whole member is
  // outside the signing input, like a receipt's own signature.
  signature: z.strictObject({ keyId, signatureAlg, signature }),
});

export type RangePackManifest = z.infer<typeof rangePackManifestSchema>;

const eventBase = {
  spec: z.literal("shownform-event/1"),
  eventId: ulid,
  tenantId: ulid,
  formId: ulid,
  receiptId: ulid,
  receiptHash: hex64,
  at: timestamp,
  keyId,
  signatureAlg,
  signature,
};

const fingerprintData = {
  channel: z.string(),
  destinationFingerprint: hex64,
  accepted: z.boolean(),
};

export const eventSchema = z.discriminatedUnion("type", [
  z.strictObject({
    ...eventBase,
    type: z.literal("webhook.delivery"),
    data: z.strictObject({
      destinationFingerprint: hex64,
      attempt: z.number().int().positive(),
      accepted: z.boolean(),
      responseCode: z.string().nullable(),
      detail: notificationDetail,
      signedPayloadHash: hex64,
    }),
  }),
  z.strictObject({
    ...eventBase,
    type: z.literal("submitter_copy.issued"),
    data: z.strictObject(fingerprintData),
  }),
  z.strictObject({
    ...eventBase,
    type: z.literal("notification.late_result"),
    data: z.strictObject({
      ...fingerprintData,
      providerResponseCode: z.string().nullable(),
      detail: eventNotificationDetail,
    }),
  }),
  z.strictObject({
    ...eventBase,
    type: z.literal("notification.resent"),
    data: z.strictObject({
      ...fingerprintData,
      providerResponseCode: z.string().nullable(),
      detail: eventNotificationDetail,
      requestedBy: z.string(),
    }),
  }),
  z.strictObject({
    ...eventBase,
    type: z.literal("payload.erased"),
    data: z.strictObject({ reason: z.enum(["request", "retention"]) }),
  }),
  z.strictObject({
    ...eventBase,
    type: z.literal("owner.acknowledged"),
    // M7.7: userRef is the opaque user id — never an
    // email; role is the acknowledger's membership role at the time.
    data: z.strictObject({
      userRef: z.string(),
      role: z.enum(["owner", "admin", "member"]),
    }),
  }),
]);

export type ReceiptEvent = z.infer<typeof eventSchema>;

/**
 * The verified request-signature evidence committed inside
 * `payloadObject.requestSignature`: the raw
 * Signature and Signature-Input field values, the resolved covered
 * component values, the computed signature base, the agent JWK it
 * verified against, and the verification verdict metadata. Committed
 * under payloadHash, erased with the payload, kit-inherited.
 */
export const requestSignatureSchema = z.strictObject({
  /** Raw Signature field value, e.g. `sig1=:base64:`. */
  signature: z.string(),
  /** Raw Signature-Input field value. */
  signatureInput: z.string(),
  /** Raw Signature-Agent field value, or null when the field was absent. */
  signatureAgent: z.string().nullable(),
  /** Covered component identifiers and the values they resolved to. */
  coveredComponents: z.array(z.strictObject({ name: z.string(), value: z.string() })),
  /** The exact ASCII signature base the Ed25519 signature covers. */
  signatureBase: z.string(),
  /** The enrolled Ed25519 public JWK the signature verified against. */
  agentJwk: z.strictObject({
    kty: z.literal("OKP"),
    crv: z.literal("Ed25519"),
    /** base64url of the 32-byte public key. */
    x: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  }),
  /** Hex SHA-256 JWK thumbprint — matches actor.attestation.keyThumbprint. */
  keyThumbprint: hex64,
  /** The winning Signature-Input label. */
  label: z.string(),
  created: z.number().int(),
  expires: z.number().int(),
  /** When this server verified the signature (RFC 3339). */
  verifiedAt: timestamp,
});

export type RequestSignature = z.infer<typeof requestSignatureSchema>;

export const keyHistorySchema = z.strictObject({
  spec: z.literal("shownform-key-history/1"),
  tenantId: ulid,
  keys: z
    .array(
      z.strictObject({
        keyId,
        alg: signatureAlg,
        publicKey: hex64,
        validFrom: timestamp,
        validTo: timestamp.nullable(),
        revokedAt: timestamp.nullable(),
        revocationNote: z.string().nullable(),
      }),
    )
    // Duplicate keyIds would make key lookup order-dependent.
    .refine((keys) => new Set(keys.map((k) => k.keyId)).size === keys.length, {
      message: "duplicate keyId in key history",
    }),
  /**
   * M7.9 (receipt spec 5): present once the tenant is deleted — the keys
   * still serve so old receipts keep verifying. The verifier
   * treats it as informational; a missing member is a live tenant.
   */
  tombstone: z.strictObject({ tenantDeletedAt: timestamp }).optional(),
});

export type KeyHistory = z.infer<typeof keyHistorySchema>;

// --- M5 transparency log (receipt spec section 5.1) ---------------

/** A note key name: no whitespace, "+", or control characters (C2SP signed-note). */
const noteKeyName = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[^+\s]+$/u)
  .refine((s) => !hasControlChar(s), {
    message: "key name must not contain control characters",
  });

/**
 * RFC 3161 timestamp anchor (receipt spec section 7). `hashedMessage` is the
 * hex SHA-256 imprint the TSA was asked to stamp — a receipt hash for
 * per-receipt anchors, the checkpoint note hash for log anchors.
 * `token` is the hex DER TimeStampToken. `stub` marks the local dev TSA.
 */
export const timestampAnchorSchema = z.strictObject({
  type: z.literal("rfc3161"),
  hashedMessage: hex64,
  genTime: timestamp,
  token: z
    .string()
    .regex(/^(?:[0-9a-f]{2})+$/)
    .max(65536),
  tsa: z.string().min(1).max(256),
  stub: z.boolean().optional(),
});

export type TimestampAnchor = z.infer<typeof timestampAnchorSchema>;

/** One leaf's membership claim in the per-tenant transparency log. */
export const logInclusionProofSchema = z.strictObject({
  logOrigin: noteKeyName,
  leafKind: z.enum(["receipt", "event"]),
  index: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  treeSize: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  /** RFC 6962 audit path: hex digests, sibling of leaf first. */
  path: z.array(hex64).max(64),
});

export type LogInclusionProof = z.infer<typeof logInclusionProofSchema>;

/**
 * The standalone evidence a verifier needs to place one leaf in the
 * transparency log: the RFC 6962 inclusion proof, the signed
 * tlog-checkpoint note it proves against, and an optional RFC 3161
 * anchor over the checkpoint. Emitted by the serve-time surface
 * and consumed by the offline verifier.
 */
export const proofBundleSchema = z.strictObject({
  spec: z.literal("shownform-proof-bundle/1"),
  inclusionProof: logInclusionProofSchema,
  checkpoint: z.string().min(1).max(MAX_NOTE_CHARS),
  timestampAnchor: timestampAnchorSchema.nullable(),
});

export type ProofBundle = z.infer<typeof proofBundleSchema>;

/**
 * The wire shape of `GET /v1/receipts/:id/proof`: the proof
 * bundle with `inclusionProof` and `checkpoint` nullable — all members
 * are null until the receipt's leaf is sequenced and a checkpoint covers
 * it. A fully populated response is a `proofBundleSchema` document.
 */
export const proofBundleViewSchema = proofBundleSchema.extend({
  inclusionProof: logInclusionProofSchema.nullable(),
  checkpoint: z.string().min(1).max(MAX_NOTE_CHARS).nullable(),
  revocationRescue: z
    .lazy(() => revocationRescueMemberSchema)
    .nullable()
    .optional(),
});

export type ProofBundleView = z.infer<typeof proofBundleViewSchema>;

/**
 * `unsigned.checkpoint` on a served receipt (receipt spec section 7): the
 * proof bundle without the redundant `spec`/`timestampAnchor` members —
 * the anchor travels in `unsigned.timestampAnchor`.
 */
export const checkpointMemberSchema = z.strictObject({
  inclusionProof: logInclusionProofSchema,
  checkpoint: z.string().min(1).max(MAX_NOTE_CHARS),
});

export type CheckpointMember = z.infer<typeof checkpointMemberSchema>;

/**
 * `unsigned.revocationRescue` (M7.15): the evidence a verifier needs to
 * accept a receipt signed by a later-revoked key — an inclusion proof
 * into the earliest covering checkpoint `C_old` (contemporaneous with
 * the revoked key), `C_old`'s stored anchor, and the consistency proof
 * from `C_old` to the log head (signed by a currently valid key).
 */
export const revocationRescueMemberSchema = z.strictObject({
  inclusionProof: logInclusionProofSchema,
  checkpoint: z.string().min(1).max(MAX_NOTE_CHARS),
  timestampAnchor: timestampAnchorSchema.nullable(),
  consistency: z
    .strictObject({
      proof: z.lazy(() => logConsistencyProofSchema),
      newCheckpoint: z.string().min(1).max(MAX_NOTE_CHARS),
    })
    .nullable(),
});

export type RevocationRescueMember = z.infer<typeof revocationRescueMemberSchema>;

/** RFC 6962 consistency proof between two checkpoint sizes (`?from=`). */
export const logConsistencyProofSchema = z.strictObject({
  oldSize: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  oldRoot: hex64,
  newSize: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  newRoot: hex64,
  path: z.array(hex64).max(64),
});

export type LogConsistencyProof = z.infer<typeof logConsistencyProofSchema>;

/**
 * The wire shape of `GET /v1/receipts/:id` (receipt spec 6.2):
 * the signed receipt with its serve-time unsigned members filled, the
 * tenant key history, the database redaction flag, and the receipt's
 * signed lifecycle events. `events` is a serve-time member: never in
 * `body_json`, never signed into the receipt. `receipt`, `keyHistory`
 * and each `events` entry stay untyped here: the dedicated verifiers
 * re-check each one and report the precise failure. `events` is absent
 * on bundles saved before M7.6, so treat a missing member as an empty
 * list.
 */
export const receiptBundleViewSchema = z.strictObject({
  spec: z.literal("shownform-receipt-bundle/1"),
  receipt: z.unknown(),
  keyHistory: z.unknown(),
  redacted: z.boolean(),
  events: z.array(z.unknown()).optional(),
});

export type ReceiptBundleView = z.infer<typeof receiptBundleViewSchema>;

/**
 * The wire shape of `GET /v1/tenants/:id/checkpoint`: the
 * tenant's latest signed note with its served mint time and age, and —
 * when `?from=<size>` was given — the RFC 6962 consistency proof from
 * that tree size plus both signed notes. All nullable members are null
 * until the first checkpoint is minted. Consumed by the offline
 * verifier.
 */
export const checkpointViewSchema = z.strictObject({
  spec: z.literal("shownform-checkpoint/1"),
  logOrigin: noteKeyName,
  checkpoint: z.string().min(1).max(MAX_NOTE_CHARS).nullable(),
  mintedAt: timestamp.nullable(),
  ageSeconds: z.number().nonnegative().nullable(),
  consistency: z
    .strictObject({
      proof: logConsistencyProofSchema,
      oldCheckpoint: z.string().min(1).max(MAX_NOTE_CHARS),
      newCheckpoint: z.string().min(1).max(MAX_NOTE_CHARS),
    })
    .optional(),
});

export type CheckpointView = z.infer<typeof checkpointViewSchema>;

/**
 * The `--tsa-anchors` trust-anchor file for the offline verifier: the
 * caller's RFC 3161 trust roots, each a hex DER certificate. `stub`
 * marks the local dev TSA root — honored only with `--allow-stub-anchor`.
 */
export const tsaAnchorFileSchema = z.strictObject({
  spec: z.literal("shownform-tsa-anchors/1"),
  anchors: z
    .array(
      z.strictObject({
        certDer: z
          .string()
          .regex(/^(?:[0-9a-f]{2})+$/)
          .max(65536),
        name: z.string().min(1).max(256).optional(),
        stub: z.boolean().optional(),
      }),
    )
    .min(1)
    .max(32),
});

export type TsaAnchorFile = z.infer<typeof tsaAnchorFileSchema>;
