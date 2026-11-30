// Seals every case in a JSON file with the JavaScript sealer and prints the
// envelopes as JSON, for tests/contract/test_javascript_interop.py to open
// with the Python implementation.
//
// The wrap functions mirror the Python test provider (tests/fake_provider.py):
// AES-256-GCM under the key's KEK, a random 12-byte nonce first, and
// additional data = SHA-256(protected bytes).
import { readFileSync } from "node:fs";

import { sealEnvelope } from "../src/envelope-sealer.mjs";

const hex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (value) => Buffer.from(value).toString("hex");

const { keks, cases } = JSON.parse(readFileSync(process.argv[2], "utf8"));

function wrapperFor(reference) {
  const [keyId, keyVersion] = reference.split("/");
  return async (dek, protectedBytes) => {
    const aad = new Uint8Array(await crypto.subtle.digest("SHA-256", protectedBytes));
    const key = await crypto.subtle.importKey("raw", hex(keks[reference]), "AES-GCM", false, [
      "encrypt",
    ]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, dek),
    );
    const wrappedKey = new Uint8Array(12 + sealed.length);
    wrappedKey.set(nonce);
    wrappedKey.set(sealed, 12);
    return {
      providerId: "test.interop",
      keyId,
      keyVersion,
      wrappingAlgorithm: "test-aes256gcm-binding-sha256",
      wrappedKey,
    };
  };
}

const envelopes = [];
for (const item of cases) {
  const envelope = await sealEnvelope(hex(item.plaintext_hex), {
    context: item.context.map(([key, value]) => [
      key,
      "text" in value ? value.text : hex(value.bytes),
    ]),
    recipients: item.recipients.map(wrapperFor),
    policyId: item.policy_id,
    chunkSize: item.chunk_size,
    createdAt: item.created_at ?? null,
  });
  envelopes.push(toHex(envelope));
}
process.stdout.write(JSON.stringify(envelopes));
