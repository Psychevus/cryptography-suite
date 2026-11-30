// The published v4.0 vectors, through the independent JavaScript reader.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  EnvelopeError,
  canonicalContext,
  deriveKeySchedule,
  headerDigest,
  inspectEnvelope,
  openEnvelope,
  readPrefix,
} from "../src/envelope-reader.mjs";

const vectors = JSON.parse(
  readFileSync(new URL("../../../docs/v4/spec/vectors/envelope-v4.0.json", import.meta.url)),
);
const hex = (value) => Uint8Array.from(Buffer.from(value, "hex"));
const toHex = (value) => Buffer.from(value).toString("hex");
const byName = new Map(vectors.vectors.map((vector) => [vector.name, vector]));

// The keys a reader of the vectors trusts: every recipient they list.
function trusted(vector) {
  return vector.recipients.map((item) => ({ providerId: item.provider_id, keyId: item.key_id }));
}

function context(pairs) {
  return pairs.map(([key, value]) => [key, "text" in value ? value.text : hex(value.bytes)]);
}

// The conforming provider of specification section 12.
function unwrapFor(vector) {
  const bindingHash = vector.intermediate.binding_sha256_hex;
  return async (recipient, protectedBytes) => {
    const digest = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", protectedBytes)));
    const listed = vector.recipients.find(
      (item) =>
        item.provider_id === recipient.providerId &&
        item.key_id === recipient.keyId &&
        item.key_version === recipient.keyVersion &&
        item.wrapped_dek_hex === toHex(recipient.wrappedKey),
    );
    if (listed === undefined) return undefined; // not a recipient it handles
    // A provider that detects a binding mismatch raises an authentication
    // failure (specification section 7).
    if (digest !== bindingHash) throw new EnvelopeError("AUTHENTICATION_FAILED");
    return hex(vector.dek_hex);
  };
}

test("vector file is the v4.0 suite-1 set", () => {
  assert.equal(vectors.suite, "CS4-AES256GCM-HKDF-SHA512-COMMIT");
  assert.ok(vectors.vectors.length >= 4);
  assert.ok(vectors.negative.length >= 12);
});

for (const vector of vectors.vectors) {
  test(`positive: ${vector.name}`, async () => {
    const envelope = hex(vector.envelope_hex);
    const intermediate = vector.intermediate;

    // Every intermediate value, step by step.
    const prefix = readPrefix(envelope);
    assert.equal(toHex(prefix.protectedBytes), intermediate.protected_bytes_hex);
    assert.equal(toHex(await headerDigest(prefix.protectedBytes)), intermediate.header_digest_hex);
    assert.equal(toHex(canonicalContext(context(vector.context))), intermediate.canonical_context_hex);
    const schedule = await deriveKeySchedule(hex(vector.dek_hex), hex(vector.message_id_hex));
    assert.equal(toHex(schedule.contentKey), intermediate.content_key_hex);
    assert.equal(toHex(schedule.keyCommitment), intermediate.key_commitment_hex);
    assert.equal(toHex(schedule.contextKey), intermediate.context_key_hex);
    assert.equal(toHex(schedule.recipientsKey), intermediate.recipients_key_hex);
    assert.equal(toHex(prefix.recipientsMac), intermediate.recipients_mac_hex);
    assert.equal(toHex(prefix.header.contextCommitment), intermediate.context_commitment_hex);

    const plaintext = await openEnvelope(envelope, {
      context: context(vector.context),
      trustedKeys: trusted(vector),
      unwrap: unwrapFor(vector),
    });
    assert.equal(toHex(plaintext), vector.plaintext_hex);

    const metadata = inspectEnvelope(envelope);
    assert.equal(metadata.authenticationStatus, "not_verified");
    assert.equal(metadata.chunkSize, vector.chunk_size);
    assert.equal(metadata.policyId, vector.policy_id);
    assert.equal(metadata.profile, vector.profile);
    assert.deepEqual(
      metadata.recipients.map((item) => [item.providerId, item.keyId, item.keyVersion]),
      vector.recipients.map((item) => [item.provider_id, item.key_id, item.key_version]),
    );
  });
}

for (const vector of vectors.negative) {
  test(`negative: ${vector.name} -> ${vector.expected_error}`, async () => {
    const base = byName.get(vector.base);
    await assert.rejects(
      openEnvelope(hex(vector.envelope_hex), {
        context: context(vector.context ?? base.context),
        trustedKeys: trusted(base),
        unwrap: unwrapFor(base),
      }),
      (error) => {
        assert.ok(error instanceof EnvelopeError, `${error}`);
        assert.equal(error.code, vector.expected_error);
        return true;
      },
    );
  });
}

test("authentication and context failures share one message", async () => {
  const base = byName.get("one-shot-multi-record-with-context-and-time");
  const wrongContext = vectors.negative.find((item) => item.name === "wrong-context");
  const tagFlipped = vectors.negative.find((item) => item.name === "record-tag-flipped");
  const messages = [];
  for (const vector of [wrongContext, tagFlipped]) {
    try {
      await openEnvelope(hex(vector.envelope_hex), {
        context: context(vector.context ?? base.context),
        trustedKeys: trusted(base),
        unwrap: unwrapFor(base),
      });
    } catch (error) {
      messages.push(error.message);
    }
  }
  assert.equal(messages.length, 2);
  assert.equal(messages[0], messages[1]);
});

test("no matching recipient is KEY_NOT_FOUND and unwrap failures are reported", async () => {
  const vector = byName.get("one-shot-two-recipients");
  const envelope = hex(vector.envelope_hex);
  await assert.rejects(
    openEnvelope(envelope, {
      context: context(vector.context),
      trustedKeys: trusted(vector),
      unwrap: async () => undefined,
    }),
    (error) => error.code === "KEY_NOT_FOUND",
  );
  const failure = new Error("key service unavailable");
  await assert.rejects(
    openEnvelope(envelope, {
      context: context(vector.context),
      trustedKeys: trusted(vector),
      unwrap: async () => {
        throw failure;
      },
    }),
    (error) => error === failure,
  );
  // A wrong data key fails the key commitment; the next recipient is tried.
  let calls = 0;
  const plaintext = await openEnvelope(envelope, {
    context: context(vector.context),
    trustedKeys: trusted(vector),
    unwrap: async (...args) => {
      calls += 1;
      return calls === 1 ? new Uint8Array(32) : unwrapFor(vector)(...args);
    },
  });
  assert.equal(toHex(plaintext), vector.plaintext_hex);
  assert.equal(calls, 2);
});
