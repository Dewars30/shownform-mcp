// node:crypto implementation of ReceiptOps — the server/CLI default.

import { createHash, createHmac, createPublicKey, verify as edVerify } from "node:crypto";
import type { ReceiptOps } from "./ops";

export const nodeOps: ReceiptOps = {
  async sha256(data) {
    return new Uint8Array(createHash("sha256").update(data).digest());
  },
  async hmacSha256(key, data) {
    return new Uint8Array(createHmac("sha256", Buffer.from(key)).update(data).digest());
  },
  async ed25519Verify(publicKey, message, signature) {
    return edVerify(
      null,
      Buffer.from(message),
      createPublicKey({ key: Buffer.from(publicKey), format: "der", type: "spki" }),
      Buffer.from(signature),
    );
  },
};
