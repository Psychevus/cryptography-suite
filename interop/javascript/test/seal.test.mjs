// The JavaScript sealer against the JavaScript reader and the format rules.
import assert from "node:assert/strict";
import { test } from "node:test";

import { inspectEnvelope, openEnvelope, readPrefix } from "../src/envelope-reader.mjs";
import { sealEnvelope } from "../src/envelope-sealer.mjs";

// A test recipient that "wraps" by XOR with a pad and records the binding.
function testRecipient(keyId) {
  const pad = crypto.getRandomValues(new Uint8Array(32));
  const bindings = [];
  const wrap = async (dek, protectedBytes) => {
    bindings.push(protectedBytes);
    return {
      providerId: "test.js",
      keyId,
      keyVersion: "1",
      wrappingAlgorithm: "test-xor",
      wrappedKey: dek.map((byte, index) => byte ^ pad[index]),
    };
  };
  const unwrap = async (recipient, protectedBytes) => {
    if (recipient.keyId !== keyId) return undefined;
    assert.deepEqual(protectedBytes, bindings.at(-1));
    return recipient.wrappedKey.map((byte, index) => byte ^ pad[index]);
  };
  return { wrap, unwrap, trusted: [{ providerId: "test.js", keyId }] };
}

const CONTEXT = { tenant: "acme", purpose: "browser-upload" };

// getRandomValues fills at most 65,536 bytes per call.
function randomBytes(size) {
  const out = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65536) {
    crypto.getRandomValues(out.subarray(offset, Math.min(size, offset + 65536)));
  }
  return out;
}

for (const [size, chunkSize] of [
  [0, 16],
  [1, 16],
  [16, 16],
  [17, 16],
  [1000, 7],
  [70_000, 65_536],
]) {
  test(`round trip: ${size} bytes in ${chunkSize}-byte records`, async () => {
    const plaintext = randomBytes(size);
    const primary = testRecipient("primary");
    const escrow = testRecipient("escrow");
    const envelope = await sealEnvelope(plaintext, {
      context: CONTEXT,
      recipients: [primary.wrap, escrow.wrap],
      policyId: "cs-policy-v1:js-test",
      chunkSize,
      createdAt: 1798761600,
    });
    for (const opener of [primary, escrow]) {
      const opened = await openEnvelope(envelope, {
        context: CONTEXT,
        trustedKeys: opener.trusted,
        unwrap: opener.unwrap,
      });
      assert.deepEqual(opened, plaintext);
    }
    const metadata = inspectEnvelope(envelope);
    assert.equal(metadata.plaintextLength, size);
    assert.equal(metadata.createdAt, 1798761600);
    assert.deepEqual(
      metadata.recipients.map((item) => item.keyId),
      ["primary", "escrow"],
    );
    await assert.rejects(
      openEnvelope(envelope, {
        context: { tenant: "other" },
        trustedKeys: primary.trusted,
        unwrap: primary.unwrap,
      }),
      (error) => error.code === "CONTEXT_MISMATCH",
    );
  });
}

test("every envelope gets a fresh data key and message identifier", async () => {
  const recipient = testRecipient("k");
  const options = { context: {}, recipients: [recipient.wrap], policyId: "p" };
  const first = readPrefix(await sealEnvelope(new Uint8Array(4), options));
  const second = readPrefix(await sealEnvelope(new Uint8Array(4), options));
  assert.notDeepEqual(first.header.messageId, second.header.messageId);
  assert.notDeepEqual(first.header.keyCommitment, second.header.keyCommitment);
});

test("arguments are validated", async () => {
  const { wrap } = testRecipient("k");
  const valid = { recipients: [wrap], policyId: "p" };
  const cases = [
    ["text", valid],
    [new Uint8Array(1), { ...valid, recipients: [] }],
    [new Uint8Array(1), { ...valid, recipients: ["not a function"] }],
    [new Uint8Array(1), { ...valid, policyId: "" }],
    [new Uint8Array(1), { ...valid, policyId: "bad\u0007id" }],
    [new Uint8Array(1), { ...valid, chunkSize: 0 }],
    [new Uint8Array(1), { ...valid, chunkSize: 4 * 1024 * 1024 + 1 }],
    [new Uint8Array(1), { ...valid, createdAt: -1 }],
    [new Uint8Array(1), { ...valid, createdAt: 1.5 }],
  ];
  for (const [plaintext, options] of cases) {
    await assert.rejects(sealEnvelope(plaintext, options));
  }
  await assert.rejects(
    sealEnvelope(new Uint8Array(1), {
      ...valid,
      recipients: [async () => ({ providerId: "a.b", keyId: "k", keyVersion: "1" })],
    }),
  );
});
