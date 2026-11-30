// Opens every case in a JSON file with the JavaScript reader and prints the
// outcomes as JSON. Driven by tests/contract/test_javascript_interop.py,
// which compares them with the Python implementation's.
//
// The unwrap callback mirrors the Python test provider (tests/fake_provider.py)
// rule for rule, so that any difference in outcome is a difference between
// the two readers: recipients of other providers are skipped; an unknown
// wrapping algorithm is CAPABILITY_UNSUPPORTED; an unknown key or version is
// KEY_NOT_FOUND; otherwise the wrap is AES-256-GCM under the key's KEK with
// nonce = the first 12 bytes and additional data = SHA-256(protected bytes).
import { readFileSync } from "node:fs";

import { EnvelopeError, openEnvelope } from "../src/envelope-reader.mjs";

const PROVIDER_ID = "test.interop";
const WRAPPING_ALGORITHM = "test-aes256gcm-binding-sha256";

class ProviderError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

const hex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (value) => Buffer.from(value).toString("hex");

const { keks, cases } = JSON.parse(readFileSync(process.argv[2], "utf8"));

// Without a case's own list, the conformance corpus's rule: every key it
// publishes is trusted, at any version, and nothing else.
const corpusTrusted = [...new Set(Object.keys(keks).map((name) => name.split("/")[0]))].map(
  (keyId) => ({ providerId: PROVIDER_ID, keyId }),
);

async function unwrap(recipient, protectedBytes) {
  if (recipient.providerId !== PROVIDER_ID) return undefined;
  if (recipient.wrappingAlgorithm !== WRAPPING_ALGORITHM) {
    throw new ProviderError("CAPABILITY_UNSUPPORTED");
  }
  const kek = keks[`${recipient.keyId}/${recipient.keyVersion}`];
  if (kek === undefined) throw new ProviderError("KEY_NOT_FOUND");
  const aad = new Uint8Array(await crypto.subtle.digest("SHA-256", protectedBytes));
  const key = await crypto.subtle.importKey("raw", hex(kek), "AES-GCM", false, ["decrypt"]);
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: recipient.wrappedKey.subarray(0, 12), additionalData: aad },
        key,
        recipient.wrappedKey.subarray(12),
      ),
    );
  } catch {
    throw new EnvelopeError("AUTHENTICATION_FAILED");
  }
}

const results = [];
for (const item of cases) {
  const context = item.context.map(([key, value]) => [
    key,
    "text" in value ? value.text : hex(value.bytes),
  ]);
  try {
    // The keys the Python reader of the same case trusts.
    const trustedKeys =
      item.trusted === undefined
        ? corpusTrusted
        : item.trusted.map(([providerId, keyId, keyVersion]) =>
            keyVersion === null ? { providerId, keyId } : { providerId, keyId, keyVersion },
          );
    const plaintext = await openEnvelope(hex(item.envelope_hex), {
      context,
      trustedKeys,
      unwrap,
      limits: item.limits ?? {},
    });
    results.push({ ok: true, plaintext_hex: toHex(plaintext) });
  } catch (error) {
    results.push({
      ok: false,
      code: typeof error?.code === "string" ? error.code : `UNEXPECTED ${error}`,
    });
  }
}
process.stdout.write(JSON.stringify(results));
