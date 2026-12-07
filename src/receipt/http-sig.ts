// RFC 9421 HTTP Message Signatures verification for the agent path.
// Pure functions: a normalized request
// in, a verdict out — no fetching, no I/O. Crypto runs through the
// injected ReceiptOps seam so the same code can bind nodeOps or webOps.
//
// Policy (Ed25519 only): the signature must cover @method, @authority,
// @path and content-digest (RFC 9530 — the body must be bound); created
// and expires are required, the lifetime may not exceed 300 s, and the
// signature must be valid right now. Component identifiers carrying
// parameters (sf, bs, tr, req, key, @query-param;name=) and derived
// components that need context we do not have (@scheme, @target-uri,
// @status, @request-response) fail closed.

import { hmacCommit } from "./hashing";
import { canonicalizeJson } from "./jcs";
import { bytesToHex, ed25519SpkiDer, type ReceiptOps, utf8 } from "./ops";
import type { RequestSignature } from "./schema";

export class HttpSigError extends Error {}

/** The request as seen on the wire, normalized by the caller. */
export interface NormalizedRequest {
  /** HTTP method, e.g. "POST". Used verbatim (methods are case-sensitive). */
  method: string;
  /** URI authority (host[:port]). Lowercased for @authority. */
  authority: string;
  /** Request target: path plus optional "?query", e.g. "/v1/x?y=1". */
  path: string;
  /** Header fields; names may be any case, values one per field line. */
  headers: Record<string, string | string[]>;
  /** Raw body bytes (Content-Digest binds these). */
  body: Uint8Array;
}

// ---- Structured Field primitives (RFC 8941 subset) ---------------------

type SfScalar =
  | { kind: "int"; value: number }
  | { kind: "str"; value: string }
  | { kind: "bytes"; value: Uint8Array }
  | { kind: "token"; value: string }
  | { kind: "bool"; value: boolean };

interface SfParam {
  key: string;
  /** null for a bare ";flag" (Boolean true). */
  value: SfScalar | null;
}

export interface SigComponent {
  name: string;
  params: SfParam[];
}

export interface SignatureInputEntry {
  label: string;
  components: SigComponent[];
  params: SfParam[];
}

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function b64encode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += B64_ALPHABET.charAt(a >> 2);
    out += B64_ALPHABET.charAt(((a & 3) << 4) | ((b ?? 0) >> 4));
    out += b === undefined ? "=" : B64_ALPHABET.charAt(((b & 15) << 2) | ((c ?? 0) >> 6));
    out += c === undefined ? "=" : B64_ALPHABET.charAt(c & 63);
  }
  return out;
}

// Hand-rolled base64 (not a crypto primitive) because this module must
// run under both nodeOps and webOps — no Buffer, no atob assumption.
function b64decode(s: string): Uint8Array {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new HttpSigError("not a byte sequence");
  }
  const body = s.endsWith("==") ? s.slice(0, -2) : s.endsWith("=") ? s.slice(0, -1) : s;
  const out = new Uint8Array((body.length * 6) / 8);
  let bits = 0;
  let acc = 0;
  let n = 0;
  for (const ch of body) {
    const v = B64_ALPHABET.indexOf(ch);
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n] = (acc >> bits) & 0xff;
      n++;
    }
  }
  return out.subarray(0, n);
}

interface Cursor {
  s: string;
  i: number;
}

function isDone(c: Cursor): boolean {
  return c.i >= c.s.length;
}

function skipOws(c: Cursor): void {
  while (c.i < c.s.length && (c.s[c.i] === " " || c.s[c.i] === "\t")) c.i++;
}

function skipSp(c: Cursor): void {
  while (c.s[c.i] === " ") c.i++;
}

function expect(c: Cursor, ch: string, what: string): void {
  if (c.s[c.i] !== ch) {
    throw new HttpSigError(`expected "${ch}" while parsing ${what} at offset ${c.i}`);
  }
  c.i++;
}

const KEY_START = /[a-z*]/;
const KEY_CHAR = /[a-z0-9_\-.*]/;

function parseKey(c: Cursor): string {
  const start = c.i;
  if (c.i >= c.s.length || !KEY_START.test(c.s[c.i] ?? "")) {
    throw new HttpSigError(`expected a dictionary key at offset ${c.i}`);
  }
  c.i++;
  while (c.i < c.s.length && KEY_CHAR.test(c.s[c.i] ?? "")) c.i++;
  return c.s.slice(start, c.i);
}

const TCHAR = /[!#$%&'*+\-.^_`|~0-9A-Za-z]/;

function parseString(c: Cursor): string {
  expect(c, '"', "string");
  let out = "";
  while (c.i < c.s.length) {
    const ch = c.s[c.i] ?? "";
    if (ch === '"') {
      c.i++;
      return out;
    }
    if (ch === "\\") {
      const next = c.s[c.i + 1];
      if (next !== '"' && next !== "\\") {
        throw new HttpSigError(`bad string escape at offset ${c.i}`);
      }
      out += next;
      c.i += 2;
      continue;
    }
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code > 0x7e) {
      throw new HttpSigError(`bad character in string at offset ${c.i}`);
    }
    out += ch;
    c.i++;
  }
  throw new HttpSigError("unterminated string");
}

function parseScalar(c: Cursor): SfScalar {
  const ch = c.s[c.i] ?? "";
  if (ch === '"') {
    return { kind: "str", value: parseString(c) };
  }
  if (ch === ":") {
    c.i++;
    const start = c.i;
    while (c.i < c.s.length && c.s[c.i] !== ":") c.i++;
    if (c.i >= c.s.length) throw new HttpSigError("unterminated byte sequence");
    const b64 = c.s.slice(start, c.i);
    c.i++;
    return { kind: "bytes", value: b64decode(b64) };
  }
  if (ch === "?") {
    const rest = c.s.slice(c.i, c.i + 2);
    if (rest === "?0" || rest === "?1") {
      c.i += 2;
      return { kind: "bool", value: rest === "?1" };
    }
    throw new HttpSigError(`bad Boolean at offset ${c.i}`);
  }
  if (ch === "-" || (ch >= "0" && ch <= "9")) {
    const start = c.i;
    if (ch === "-") c.i++;
    let digits = 0;
    while (c.i < c.s.length && (c.s[c.i] ?? "") >= "0" && (c.s[c.i] ?? "") <= "9") {
      c.i++;
      digits++;
    }
    if (digits === 0) throw new HttpSigError(`bad number at offset ${start}`);
    if (c.s[c.i] === ".") {
      throw new HttpSigError(`decimal parameters are not supported at offset ${start}`);
    }
    if (digits > 15) {
      throw new HttpSigError(`integer too large at offset ${start}`);
    }
    return { kind: "int", value: Number.parseInt(c.s.slice(start, c.i), 10) };
  }
  if (/[A-Za-z*]/.test(ch)) {
    const start = c.i;
    c.i++;
    while (c.i < c.s.length && (TCHAR.test(c.s[c.i] ?? "") || c.s[c.i] === ":" || c.s[c.i] === "/"))
      c.i++;
    return { kind: "token", value: c.s.slice(start, c.i) };
  }
  throw new HttpSigError(`expected a bare item at offset ${c.i}`);
}

function parseParams(c: Cursor): SfParam[] {
  const params: SfParam[] = [];
  while (c.s[c.i] === ";") {
    c.i++;
    skipSp(c);
    const key = parseKey(c);
    if (params.some((p) => p.key === key)) {
      throw new HttpSigError(`duplicate parameter "${key}"`);
    }
    let value: SfScalar | null = null;
    if (c.s[c.i] === "=") {
      c.i++;
      value = parseScalar(c);
    }
    params.push({ key, value });
  }
  return params;
}

function parseInnerList(c: Cursor): SigComponent[] {
  expect(c, "(", "inner list");
  const components: SigComponent[] = [];
  skipSp(c);
  if (c.s[c.i] === ")") {
    c.i++;
    return components;
  }
  for (;;) {
    if (c.s[c.i] !== '"') {
      throw new HttpSigError(`covered components must be strings at offset ${c.i}`);
    }
    const name = parseString(c);
    const params = parseParams(c);
    components.push({ name, params });
    // inner-list = "(" *SP [item *(1*SP item)] *SP ")" — items must be
    // separated by at least one SP; '"a""b"' is malformed.
    const beforeWs = c.i;
    skipSp(c);
    if (c.s[c.i] === ")") {
      c.i++;
      return components;
    }
    if (c.i === beforeWs) {
      throw new HttpSigError(`inner-list items need a space separator at offset ${c.i}`);
    }
  }
}

/**
 * Parse a Signature-Input field value (RFC 8941 dictionary whose members
 * are inner lists of component identifiers plus signature parameters).
 */
export function parseSignatureInput(header: string): SignatureInputEntry[] {
  const c: Cursor = { s: header, i: 0 };
  const entries: SignatureInputEntry[] = [];
  skipOws(c);
  while (!isDone(c)) {
    const label = parseKey(c);
    if (entries.some((e) => e.label === label)) {
      throw new HttpSigError(`duplicate signature label "${label}"`);
    }
    expect(c, "=", "signature-input member");
    const components = parseInnerList(c);
    const params = parseParams(c);
    entries.push({ label, components, params });
    skipOws(c);
    if (isDone(c)) break;
    expect(c, ",", "signature-input dictionary");
    skipOws(c);
  }
  if (entries.length === 0) {
    throw new HttpSigError("empty Signature-Input field");
  }
  return entries;
}

/** Parse `label=:b64:` dictionaries (Signature and Content-Digest). */
function parseByteDict(header: string, what: string): Map<string, Uint8Array> {
  const c: Cursor = { s: header, i: 0 };
  const out = new Map<string, Uint8Array>();
  skipOws(c);
  while (!isDone(c)) {
    const label = parseKey(c);
    expect(c, "=", `${what} member`);
    const value = parseScalar(c);
    if (value.kind !== "bytes") {
      throw new HttpSigError(`${what} member "${label}" is not a byte sequence`);
    }
    const params = parseParams(c);
    if (params.length > 0) {
      throw new HttpSigError(`${what} member "${label}" carries parameters`);
    }
    if (out.has(label)) {
      throw new HttpSigError(`duplicate ${what} member "${label}"`);
    }
    out.set(label, value.value);
    skipOws(c);
    if (isDone(c)) break;
    expect(c, ",", `${what} dictionary`);
    skipOws(c);
  }
  return out;
}

/** Parse the Signature field value: `label=:signature-bytes:`. */
export function parseSignatureHeader(header: string): Map<string, Uint8Array> {
  return parseByteDict(header, "Signature");
}

/** Parse a Content-Digest field value: `sha-256=:digest:` (RFC 9530). */
export function parseContentDigest(header: string): Map<string, Uint8Array> {
  return parseByteDict(header, "Content-Digest");
}

// ---- Canonical serialization -------------------------------------------

function sfString(s: string): string {
  return `"${s.replace(/["\\]/g, "\\$&")}"`;
}

function serializeScalar(v: SfScalar): string {
  switch (v.kind) {
    case "int":
      return String(v.value);
    case "str":
      return sfString(v.value);
    case "bytes":
      return `:${b64encode(v.value)}:`;
    case "token":
      return v.value;
    case "bool":
      return v.value ? "?1" : "?0";
  }
}

function serializeParams(params: SfParam[]): string {
  return params
    .map((p) => `;${p.key}${p.value === null ? "" : `=${serializeScalar(p.value)}`}`)
    .join("");
}

function serializeComponentId(component: SigComponent): string {
  return sfString(component.name) + serializeParams(component.params);
}

/** Canonical inner list + parameters, the @signature-params line value. */
export function serializeSignatureParams(entry: SignatureInputEntry): string {
  return `(${entry.components.map(serializeComponentId).join(" ")})${serializeParams(entry.params)}`;
}

// ---- Component resolution ------------------------------------------------

const FIELD_NAME = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;

function headerValue(request: NormalizedRequest, name: string): string | undefined {
  const lower = name.toLowerCase();
  let value = request.headers[lower];
  let seenKey = value === undefined ? null : lower;
  for (const [k, v] of Object.entries(request.headers)) {
    if (k.toLowerCase() === lower && k !== seenKey) {
      if (value !== undefined) {
        // Two keys differing only by case are ambiguous: which one did
        // the signer see? Fail closed rather than pick one.
        throw new HttpSigError(`field "${name}" appears under two differently-cased names`);
      }
      value = v;
      seenKey = k;
    }
  }
  if (value === undefined) return undefined;
  const lines = Array.isArray(value) ? value : [value];
  const parts: string[] = [];
  for (const line of lines) {
    if (line.includes("\r") || line.includes("\n")) {
      throw new HttpSigError(`field "${name}" contains a line break`);
    }
    parts.push(line.trim());
  }
  return parts.join(", ");
}

function splitPath(path: string): { path: string; query: string | null } {
  const q = path.indexOf("?");
  if (q === -1) return { path, query: null };
  return { path: path.slice(0, q), query: path.slice(q + 1) };
}

function resolveComponent(request: NormalizedRequest, name: string): string {
  if (name.startsWith("@")) {
    switch (name) {
      case "@method":
        return request.method;
      case "@authority":
        return request.authority.toLowerCase();
      case "@path": {
        const { path } = splitPath(request.path);
        return path === "" ? "/" : path;
      }
      case "@query": {
        const { query } = splitPath(request.path);
        return query === null ? "?" : `?${query}`;
      }
      case "@request-target":
        return request.path;
      case "@signature-params":
        throw new HttpSigError("@signature-params must not be a covered component");
      default:
        throw new HttpSigError(`unsupported derived component "${name}"`);
    }
  }
  if (!FIELD_NAME.test(name)) {
    throw new HttpSigError(`bad field component name "${name}"`);
  }
  const value = headerValue(request, name);
  if (value === undefined) {
    throw new HttpSigError(`covered field "${name}" is not present in the request`);
  }
  return value;
}

/**
 * Rebuild the RFC 9421 §2.5 signature base for one Signature-Input entry.
 * Throws HttpSigError when a component cannot be resolved (unknown
 * derived name, absent field, unsupported parameters).
 */
export function buildSignatureBase(request: NormalizedRequest, entry: SignatureInputEntry): string {
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const component of entry.components) {
    const id = serializeComponentId(component);
    if (seen.has(id)) {
      throw new HttpSigError(`component "${component.name}" is covered twice`);
    }
    seen.add(id);
    if (component.params.length > 0) {
      throw new HttpSigError(
        `component "${component.name}" carries parameters this verifier does not implement`,
      );
    }
    const value = resolveComponent(request, component.name);
    lines.push(`${serializeComponentId(component)}: ${value}`);
  }
  lines.push(`"@signature-params": ${serializeSignatureParams(entry)}`);
  const base = lines.join("\n");
  for (const ch of base) {
    if (ch.charCodeAt(0) > 0x7e) {
      throw new HttpSigError("signature base contains non-ASCII characters");
    }
  }
  return base;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

type DigestVerdict = "ok" | "malformed" | "no-sha256" | "mismatch";

async function digestVerdict(
  body: Uint8Array,
  digestHeader: string,
  ops: ReceiptOps,
): Promise<DigestVerdict> {
  let digests: Map<string, Uint8Array>;
  try {
    digests = parseContentDigest(digestHeader);
  } catch {
    return "malformed";
  }
  const expected = digests.get("sha-256");
  if (expected === undefined) return "no-sha256";
  return bytesEqual(expected, await ops.sha256(body)) ? "ok" : "mismatch";
}

/**
 * True when the Content-Digest field carries a sha-256 entry that equals
 * SHA-256(body). Malformed fields and digests without a sha-256 member
 * return false.
 */
export async function checkContentDigest(
  body: Uint8Array,
  digestHeader: string,
  ops: ReceiptOps,
): Promise<boolean> {
  return (await digestVerdict(body, digestHeader, ops)) === "ok";
}

// ---- Verification ---------------------------------------------------------

/**
 * Hex SHA-256 JWK thumbprint: SHA-256 over the JCS of the RFC 7638
 * required member set {crv,kty,x}. Hex (not the RFC's base64url) because
 * the receipt format is lowercase-hex throughout (the ShownForm receipt spec §1).
 * This is the `keyid` an agent names in Signature-Input and the value
 * `actor.attestation.keyThumbprint` records.
 */
export async function jwkThumbprint(
  jwk: { kty: string; crv: string; x: string },
  ops: ReceiptOps,
): Promise<string> {
  return bytesToHex(
    await ops.sha256(utf8(canonicalizeJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))),
  );
}

/** Raw 32-byte public key out of an Ed25519 JWK's `x` member, or null. */
export function jwkPublicKeyBytes(jwk: { x: string }): Uint8Array | null {
  try {
    // JWK x is unpadded base64url; the field decoder wants padded b64.
    const b64 = jwk.x.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const raw = b64decode(padded);
    return raw.length === 32 ? raw : null;
  } catch {
    return null;
  }
}

/**
 * Derive the public `actor.attestation` member from the committed
 * requestSignature evidence and the submission's mac_key.
 * The signer calls this inside signPendingReceipt; a kit verifier calls
 * it to check the receipt's claim against the committed evidence.
 * signatureAgent surfaces only when the raw field is an https URL —
 * anything else is recorded (verbatim, committed) but reported null.
 */
export async function deriveAttestation(
  evidence: RequestSignature,
  macKey: Uint8Array | string,
  ops: ReceiptOps,
): Promise<{
  method: "http-message-signatures";
  keyThumbprint: string;
  signatureAgent: string | null;
  verifiedAt: string;
  signatureBaseHash: string;
}> {
  return {
    method: "http-message-signatures",
    keyThumbprint: evidence.keyThumbprint,
    // Only a clean single https URL is attested; a combined or otherwise
    // shaped field value normalizes to null (the schema enforces the same).
    signatureAgent: /^https:\/\/\S+$/.test(evidence.signatureAgent ?? "")
      ? evidence.signatureAgent
      : null,
    verifiedAt: evidence.verifiedAt,
    signatureBaseHash: await hmacCommit(macKey, evidence.signatureBase, ops),
  };
}

export const REQUIRED_COVERED_COMPONENTS = [
  "@method",
  "@authority",
  "@path",
  "content-digest",
] as const;

export const MAX_SIGNATURE_LIFETIME_SECONDS = 300;

/** Labels beyond this are never tried: each costs a key resolution. */
const MAX_SIGNATURE_LABELS = 8;

/** Key resolution is injected: the crypto package never fetches. */
export type HttpSigKeyLookup = (keyId: string) => Promise<Uint8Array | null>;

/**
 * Binary evidence verdict — unlike VerifyResult in verify-core.ts there
 * are no warnings: a signature either verifies end to end or it fails.
 */
export interface HttpSigVerification {
  ok: boolean;
  /** Why it failed; null when ok. */
  reason: string | null;
  label?: string;
  keyId?: string;
  created?: number;
  expires?: number;
  /** Canonical serialization of the covered list + signature parameters. */
  signatureInput?: string;
  /** Base64 signature bytes as carried on the wire. */
  signature?: string;
  /** The exact ASCII string the Ed25519 signature covers. */
  signatureBase?: string;
  coveredComponents?: Array<{ name: string; value: string }>;
}

function fail(reason: string): HttpSigVerification {
  return { ok: false, reason };
}

function scalarText(v: SfScalar | null | undefined): string | null {
  if (v === null || v === undefined) return null;
  if (v.kind === "str" || v.kind === "token") return v.value;
  return null;
}

function scalarInt(v: SfScalar | null | undefined): number | null {
  return v?.kind === "int" ? v.value : null;
}

/**
 * Verify a request's RFC 9421 signature. Iterates the Signature-Input
 * labels in order (at most MAX_SIGNATURE_LABELS of them) and returns the
 * first that verifies end to end; when none do, the first failure reason
 * is returned. Policy per the module header is fixed: required coverage,
 * Ed25519, 300 s lifetime bound.
 */
export async function verifyMessageSignature(
  request: NormalizedRequest,
  lookupKey: HttpSigKeyLookup,
  ops: ReceiptOps,
  opts?: {
    /** Epoch seconds; injectable so tests control validity windows. */
    now?: number;
  },
): Promise<HttpSigVerification> {
  const now = opts?.now ?? Math.floor(Date.now() / 1000);

  let inputHeader: string | undefined;
  let signatureHeader: string | undefined;
  try {
    inputHeader = headerValue(request, "signature-input");
    signatureHeader = headerValue(request, "signature");
  } catch (e) {
    return fail(e instanceof HttpSigError ? e.message : "malformed signature fields");
  }
  if (inputHeader === undefined) {
    return fail("the request has no Signature-Input field");
  }
  if (signatureHeader === undefined) {
    return fail("the request has no Signature field");
  }

  let entries: SignatureInputEntry[];
  let signatures: Map<string, Uint8Array>;
  try {
    entries = parseSignatureInput(inputHeader);
    signatures = parseSignatureHeader(signatureHeader);
  } catch (e) {
    return fail(
      `cannot parse signature fields: ${e instanceof HttpSigError ? e.message : "malformed"}`,
    );
  }

  let firstReason: string | null = null;
  for (const entry of entries.slice(0, MAX_SIGNATURE_LABELS)) {
    const verdict = await verifyOne(request, entry, signatures, lookupKey, ops, now);
    if (verdict.ok) return verdict;
    if (firstReason === null && verdict.reason !== null) {
      firstReason = verdict.reason;
    }
  }
  return fail(firstReason ?? "no signature verified");
}

async function verifyOne(
  request: NormalizedRequest,
  entry: SignatureInputEntry,
  signatures: Map<string, Uint8Array>,
  lookupKey: HttpSigKeyLookup,
  ops: ReceiptOps,
  now: number,
): Promise<HttpSigVerification> {
  const covered = new Set(entry.components.map((c) => c.name.toLowerCase()));
  const missing = REQUIRED_COVERED_COMPONENTS.find((r) => !covered.has(r));
  if (missing !== undefined) {
    return fail(`signature "${entry.label}" does not cover ${missing}`);
  }

  const params = new Map(entry.params.map((p) => [p.key, p.value]));
  const keyId = scalarText(params.get("keyid"));
  if (keyId === null) {
    return fail(`signature "${entry.label}" has no usable keyid parameter`);
  }
  const alg = params.get("alg");
  if (alg !== undefined) {
    const algText = scalarText(alg);
    if (algText !== "ed25519") {
      return fail(`signature "${entry.label}" uses algorithm ${algText ?? "?"}, not ed25519`);
    }
  }

  const created = scalarInt(params.get("created"));
  if (created === null) {
    return fail(`signature "${entry.label}" has no integer created parameter`);
  }
  const expires = scalarInt(params.get("expires"));
  if (expires === null) {
    return fail(`signature "${entry.label}" has no integer expires parameter`);
  }
  if (expires <= created) {
    return fail(`signature "${entry.label}" expires before it was created`);
  }
  if (expires - created > MAX_SIGNATURE_LIFETIME_SECONDS) {
    return fail(
      `signature "${entry.label}" lifetime ${expires - created}s exceeds the ${MAX_SIGNATURE_LIFETIME_SECONDS}s maximum`,
    );
  }
  if (now < created) {
    return fail(`signature "${entry.label}" is not yet valid`);
  }
  if (now > expires) {
    return fail(`signature "${entry.label}" has expired`);
  }

  const signature = signatures.get(entry.label);
  if (signature === undefined) {
    return fail(`the Signature field has no "${entry.label}" member`);
  }

  let publicKey: Uint8Array | null;
  try {
    publicKey = await lookupKey(keyId);
  } catch {
    // A resolver that throws (e.g. database down) fails closed like an
    // unknown key — the request still gets a verdict, never a crash.
    publicKey = null;
  }
  if (publicKey === null) {
    return fail(`no Ed25519 key resolves for keyid "${keyId}"`);
  }

  let signatureBase: string;
  try {
    signatureBase = buildSignatureBase(request, entry);
  } catch (e) {
    return fail(e instanceof HttpSigError ? e.message : "cannot build the signature base");
  }

  // content-digest coverage is required, so the field is present (the
  // base build above would have failed otherwise). Its value must still
  // match the body: coverage proves the signer saw *a* digest header,
  // this proves it described *this* body.
  let digestHeader: string | undefined;
  try {
    digestHeader = headerValue(request, "content-digest");
  } catch (e) {
    return fail(e instanceof HttpSigError ? e.message : "malformed Content-Digest field");
  }
  const verdict =
    digestHeader === undefined ? "malformed" : await digestVerdict(request.body, digestHeader, ops);
  if (verdict === "malformed") {
    return fail("the Content-Digest field is missing or malformed");
  }
  if (verdict === "no-sha256") {
    return fail("Content-Digest carries no sha-256 entry this verifier can check");
  }
  if (verdict === "mismatch") {
    return fail("Content-Digest does not match the request body");
  }

  let valid: boolean;
  try {
    valid = await ops.ed25519Verify(ed25519SpkiDer(publicKey), utf8(signatureBase), signature);
  } catch {
    valid = false;
  }
  if (!valid) {
    return fail(`signature "${entry.label}" does not verify`);
  }

  return {
    ok: true,
    reason: null,
    label: entry.label,
    keyId,
    created,
    expires,
    signatureInput: serializeSignatureParams(entry),
    signature: b64encode(signature),
    signatureBase,
    coveredComponents: entry.components.map((c) => ({
      name: c.name,
      value: resolveComponent(request, c.name),
    })),
  };
}
