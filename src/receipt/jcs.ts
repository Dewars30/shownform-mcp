import serialize from "canonicalize";

/**
 * RFC 8785 JCS canonicalization. Returns the canonical JSON string; the digest
 * input is its UTF-8 encoding. Throws on data that cannot be canonical JSON:
 * lone surrogates, NaN, Infinity, circular references, and unserializable
 * values (undefined, functions, symbols).
 */
export function canonicalizeJson(value: unknown): string {
  const out = serialize(value);
  if (out === undefined) {
    throw new TypeError("value cannot be represented as canonical JSON");
  }
  return out;
}
