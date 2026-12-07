// RFC 3161 TimeStampToken verification (the ShownForm receipt spec section 9 step 8). Pure and offline: parses the token, binds the imprint to
// the claimed hash, verifies the CMS signature over TSTInfo, and chains
// the signer certificate to caller-supplied trust anchors. The anchor
// set is the trust input — an empty set can never pass, and stub-marked
// anchors count only when allowStub is set. pkijs does the ASN.1/CMS work
// through an explicit CryptoEngine: this module never touches the global
// pkijs engine, so no state leaks into the browser verifier.

import * as asn1js from "asn1js";
import {
  Certificate,
  ContentInfo,
  ExtKeyUsage,
  type ICryptoEngine,
  IssuerAndSerialNumber,
  id_eContentType_TSTInfo,
  type RelativeDistinguishedNames,
  SignedData,
  TSTInfo,
} from "pkijs";
import { bytesToHex, hexToBytes } from "./ops";

const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_KP_TIME_STAMPING = "1.3.6.1.5.5.7.3.8";
const OID_COMMON_NAME = "2.5.4.3";
const MAX_CHAIN_DEPTH = 8;

/**
 * One caller-supplied trust anchor for timestamp verification.
 * Anchors are the whole trust decision: `verifyTimestampToken` trusts
 * nothing the token itself embeds.
 */
export interface TimestampTrustAnchor {
  /** Anchor certificate, hex DER. */
  certDer: string;
  /** Optional label used only in failure reasons; the cert rules. */
  name?: string;
  /** Marks the local dev TSA root — counted only when allowStub is set. */
  stub?: boolean;
}

export interface VerifyTimestampTokenInput {
  /** TimeStampToken (CMS ContentInfo over SignedData), hex DER. */
  token: string;
  /** The hash the token must have stamped: 32 bytes, lowercase hex. */
  expectedHash: string;
  trustAnchors: TimestampTrustAnchor[];
  /** Admit anchors tagged `stub: true` — the `--allow-stub-anchor` seam. */
  allowStub?: boolean;
}

export interface TimestampVerifyResult {
  ok: boolean;
  /** Why it failed; null when ok. Wording follows ShownForm's claims rules. */
  reason: string | null;
  /** TSTInfo genTime as RFC 3339 ms/Z; null on failure. */
  genTime: string | null;
  /** Signer certificate's subject name for reporting; null on failure. */
  tsaName: string | null;
  /** True when the accepted chain terminated at a stub-marked anchor. */
  stub: boolean;
}

function fail(reason: string): TimestampVerifyResult {
  return { ok: false, reason, genTime: null, tsaName: null, stub: false };
}

function derBytes(cert: Certificate): Uint8Array {
  // tbsView is the exact signed TBS bytes — a stable identity for
  // "the signer cert is the anchor" comparisons.
  return new Uint8Array(cert.tbsView);
}

function nameDer(name: RelativeDistinguishedNames): Uint8Array {
  return new Uint8Array(name.toSchema().toBER());
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function validAt(cert: Certificate, at: Date): boolean {
  return cert.notBefore.value <= at && at <= cert.notAfter.value;
}

function subjectName(cert: Certificate): string | null {
  const cn = cert.subject.typesAndValues.find((t) => t.type === OID_COMMON_NAME);
  if (cn !== undefined) return cn.value.valueBlock.value;
  const first = cert.subject.typesAndValues[0];
  return first === undefined ? null : first.value.valueBlock.value;
}

interface ParsedAnchor {
  entry: TimestampTrustAnchor;
  cert: Certificate;
  subjectDer: Uint8Array;
}

/**
 * Walks signer → issuers (through certs embedded in the token) until a
 * hop is byte-identical to an anchor or verifiably issued by one, with
 * every hop valid at genTime. Returns the anchor that closed the chain.
 */
async function chainToAnchor(
  signer: Certificate,
  tokenCerts: Certificate[],
  anchors: ParsedAnchor[],
  genTime: Date,
  engine: ICryptoEngine,
): Promise<{ anchor: ParsedAnchor } | { reason: string }> {
  if (!validAt(signer, genTime)) {
    return { reason: "the signer certificate was not valid at the timestamp's genTime" };
  }
  let current = signer;
  const seen = new Set<string>([bytesToHex(derBytes(current))]);
  for (let depth = 0; depth < MAX_CHAIN_DEPTH; depth++) {
    const issuerDer = nameDer(current.issuer);
    for (const a of anchors) {
      if (bytesEq(derBytes(current), derBytes(a.cert))) return { anchor: a };
      if (!validAt(a.cert, genTime)) continue;
      if (bytesEq(issuerDer, a.subjectDer) && (await current.verify(a.cert, engine))) {
        return { anchor: a };
      }
    }
    // An issuer name alone proves nothing — the candidate must have
    // actually signed `current`, or a self-signed cert naming an anchor
    // as its issuer could ride an embedded copy of that anchor in.
    let next: Certificate | undefined;
    for (const c of tokenCerts) {
      if (!bytesEq(nameDer(c.subject), issuerDer)) continue;
      if (seen.has(bytesToHex(derBytes(c)))) continue;
      if (await current.verify(c, engine)) {
        next = c;
        break;
      }
    }
    if (next === undefined) {
      return { reason: "the signer certificate does not chain to a supplied trust anchor" };
    }
    if (!validAt(next, genTime)) {
      return { reason: "a certificate in the timestamp chain was not valid at genTime" };
    }
    seen.add(bytesToHex(derBytes(next)));
    current = next;
  }
  return { reason: "the timestamp certificate chain is too deep to be trusted" };
}

function ekuSatisfied(cert: Certificate): boolean {
  const ext = cert.extensions?.find((e) => e.extnID === OID_EXT_KEY_USAGE);
  if (ext === undefined) return false;
  let eku = ext.parsedValue instanceof ExtKeyUsage ? ext.parsedValue : undefined;
  if (eku === undefined) {
    try {
      eku = new ExtKeyUsage({
        schema: asn1js.fromBER(ext.extnValue.valueBlock.valueHex).result,
      });
    } catch {
      return false;
    }
  }
  return eku.keyPurposes.length === 1 && eku.keyPurposes[0] === OID_KP_TIME_STAMPING;
}

/**
 * RFC 3161 §2.4.2 verification, offline: parse ContentInfo → SignedData →
 * TSTInfo; the imprint must be SHA-256 and byte-equal to expectedHash;
 * the CMS signature must verify; the signer cert must carry the
 * id-kp-timeStamping EKU and chain to a caller-supplied anchor.
 */
export async function verifyTimestampTokenImpl(
  input: VerifyTimestampTokenInput,
  engine: ICryptoEngine,
): Promise<TimestampVerifyResult> {
  let expected: Uint8Array;
  try {
    expected = hexToBytes(input.expectedHash, "expectedHash");
  } catch {
    return fail("expectedHash must be 32 bytes of lowercase hex");
  }
  if (expected.length !== 32) {
    return fail("expectedHash must be 32 bytes of lowercase hex");
  }

  let tokenBytes: Uint8Array;
  try {
    tokenBytes = hexToBytes(input.token, "token");
  } catch {
    return fail("the timestamp token is not lowercase hex");
  }

  const anchors: ParsedAnchor[] = [];
  const droppedStub = input.allowStub !== true && input.trustAnchors.some((a) => a.stub === true);
  for (const [i, entry] of input.trustAnchors.entries()) {
    if (entry.stub === true && input.allowStub !== true) continue;
    let cert: Certificate;
    try {
      cert = Certificate.fromBER(
        new Uint8Array(hexToBytes(entry.certDer, `trustAnchors[${i}].certDer`)),
      );
    } catch {
      return fail(`trust anchor ${i} is not a DER certificate`);
    }
    anchors.push({ entry, cert, subjectDer: nameDer(cert.subject) });
  }
  if (anchors.length === 0) {
    return fail(
      droppedStub
        ? "all supplied trust anchors are stub anchors and allowStub is not set"
        : "no trust anchors were supplied; a timestamp anchor is only as strong as its anchor set",
    );
  }

  let signedData: SignedData;
  try {
    const info = ContentInfo.fromBER(new Uint8Array(tokenBytes));
    if (info.contentType !== ContentInfo.SIGNED_DATA) {
      return fail("the timestamp token is not a CMS SignedData container");
    }
    signedData = new SignedData({ schema: info.content });
  } catch {
    return fail("the timestamp token cannot be parsed");
  }
  if (signedData.encapContentInfo.eContentType !== id_eContentType_TSTInfo) {
    return fail("the timestamp token's content is not TSTInfo");
  }
  const eContent = signedData.encapContentInfo.eContent;
  if (!(eContent instanceof asn1js.OctetString)) {
    return fail("the timestamp token carries no TSTInfo content");
  }
  // getValue() on a primitive OCTET STRING is the TSTInfo DER bytes.
  const eContentBytes = new Uint8Array(eContent.getValue());
  let tst: TSTInfo;
  try {
    tst = new TSTInfo({ schema: asn1js.fromBER(eContentBytes).result });
  } catch {
    return fail("the timestamp token's TSTInfo cannot be parsed");
  }

  if (tst.messageImprint.hashAlgorithm.algorithmId !== OID_SHA256) {
    return fail("the timestamp token's message imprint is not SHA-256");
  }
  const imprint = new Uint8Array(tst.messageImprint.hashedMessage.valueBlock.valueHex);
  if (!bytesEq(imprint, expected)) {
    return fail("the timestamp token's imprint does not match the claimed hash");
  }

  const tokenCerts = (signedData.certificates ?? []).filter(
    (c): c is Certificate => c instanceof Certificate,
  );

  // Signature verification by hand: pkijs's SignedData.verify wants the
  // original stamped data for TSTInfo, but this interface is hash-only
  // by design (the anchor binds a bare digest). So: find the signer cert
  // by sid, check the mandatory signedAttrs (content-type, then
  // message-digest over the TSTInfo bytes), then verify the signature
  // over the DER of signedAttrs as a SET.
  if (signedData.signerInfos.length !== 1) {
    return fail("the timestamp token must carry exactly one signer");
  }
  const signerInfo = signedData.signerInfos[0] as (typeof signedData.signerInfos)[number];
  let signerCert: Certificate | null = null;
  if (signerInfo.sid instanceof IssuerAndSerialNumber) {
    signerCert =
      tokenCerts.find(
        (c) =>
          c.issuer.isEqual(signerInfo.sid.issuer) &&
          c.serialNumber.isEqual(signerInfo.sid.serialNumber),
      ) ?? null;
  }
  if (signerCert === null) {
    return fail("the timestamp token carries no signer certificate matching its signer id");
  }

  const signedAttrs = signerInfo.signedAttrs?.attributes;
  if (signedAttrs === undefined || signedAttrs.length === 0) {
    return fail("the timestamp token has no signed attributes to verify");
  }
  const contentTypeValue = signedAttrs.find((a) => a.type === OID_CONTENT_TYPE)?.values[0];
  if (
    !(contentTypeValue instanceof asn1js.ObjectIdentifier) ||
    contentTypeValue.valueBlock.toString() !== id_eContentType_TSTInfo
  ) {
    return fail("the timestamp signature does not bind the TSTInfo content type");
  }
  const messageDigestValue = signedAttrs.find((a) => a.type === OID_MESSAGE_DIGEST)?.values[0];
  if (!(messageDigestValue instanceof asn1js.OctetString)) {
    return fail("the timestamp token lacks the message-digest signed attribute");
  }

  if (signerInfo.digestAlgorithm.algorithmId !== OID_SHA256) {
    return fail("the timestamp token's signature digest is not SHA-256");
  }
  const digestAlg = engine.getAlgorithmByOID(signerInfo.digestAlgorithm.algorithmId) as {
    name?: string;
  };
  if (typeof digestAlg.name !== "string") {
    return fail("the timestamp token's signature digest algorithm is unsupported");
  }
  const stamped = new Uint8Array(
    await engine.digest({ name: digestAlg.name }, eContentBytes as BufferSource),
  );
  if (!bytesEq(stamped, new Uint8Array(messageDigestValue.valueBlock.valueHex))) {
    return fail("the timestamp token's message-digest attribute does not match its content");
  }

  const signedAttrsEncoded =
    signerInfo.signedAttrs !== undefined && signerInfo.signedAttrs.encodedValue.byteLength > 0
      ? signerInfo.signedAttrs.encodedValue
      : (signerInfo.signedAttrs?.toSchema().toBER() as ArrayBuffer);
  let signatureOk = false;
  try {
    signatureOk =
      signerInfo.signatureAlgorithm.algorithmId === OID_RSA_ENCRYPTION
        ? await engine.verifyWithPublicKey(
            signedAttrsEncoded,
            signerInfo.signature,
            signerCert.subjectPublicKeyInfo,
            signerInfo.signatureAlgorithm,
            digestAlg.name,
          )
        : await engine.verifyWithPublicKey(
            signedAttrsEncoded,
            signerInfo.signature,
            signerCert.subjectPublicKeyInfo,
            signerInfo.signatureAlgorithm,
          );
  } catch {
    signatureOk = false;
  }
  if (!signatureOk) {
    return fail("the timestamp signature does not verify");
  }

  const chained = await chainToAnchor(signerCert, tokenCerts, anchors, tst.genTime, engine);
  if ("reason" in chained) return fail(chained.reason);

  // RFC 3161 §2.3: the TSA key must be marked for timestamping only.
  if (!ekuSatisfied(signerCert)) {
    return fail("the signer certificate lacks the id-kp-timeStamping extended key usage");
  }

  return {
    ok: true,
    reason: null,
    genTime: tst.genTime.toISOString(),
    tsaName: subjectName(signerCert),
    stub: chained.anchor.entry.stub === true,
  };
}
