// RFC-0035 blind review: JS-1 to JS-5, the reader and sealer findings.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  EnvelopeError,
  canonicalContext,
  decodeCbor,
  openEnvelope,
  readPrefix,
} from "../src/envelope-reader.mjs";
import { sealEnvelope } from "../src/envelope-sealer.mjs";
import { cMap, cUint, craft } from "./craft.mjs";

const KEK = crypto.getRandomValues(new Uint8Array(32));
const KEKS = { "orders/1": KEK, "escrow/1": KEK };
const TRUSTED = [{ providerId: "test.interop", keyId: "orders" }];

// Mirrors tests/fake_provider.py: AES-GCM under the KEK, bound to the header.
function unwrapper(calls = []) {
  return async (recipient, protectedBytes, trustedKey) => {
    calls.push([recipient.keyId, recipient.keyVersion, trustedKey?.keyId]);
    const kek = KEKS[`${recipient.keyId}/${recipient.keyVersion}`];
    if (kek === undefined) throw new EnvelopeError("KEY_NOT_FOUND");
    const aad = new Uint8Array(await crypto.subtle.digest("SHA-256", protectedBytes));
    const key = await crypto.subtle.importKey("raw", kek, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: recipient.wrappedKey.subarray(0, 12), additionalData: aad },
        key,
        recipient.wrappedKey.subarray(12),
      ),
    );
  };
}

const rejectsWith = (promise, code) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof EnvelopeError, `${error}`);
    assert.equal(error.code, code);
    return true;
  });

test("JS-1: an untrusted recipient never reaches unwrap", async () => {
  // A key the reader's credentials could use, named by the envelope only.
  const { envelope } = await craft({
    keks: KEKS,
    plaintext: new TextEncoder().encode("forged"),
    recipients: [{ keyId: "escrow", keyVersion: "1" }],
  });
  const calls = [];
  await rejectsWith(
    openEnvelope(envelope, { trustedKeys: TRUSTED, unwrap: unwrapper(calls) }),
    "KEY_NOT_FOUND",
  );
  assert.deepEqual(calls, []);
  // Trusted, it opens; unwrap is told which configured key matched.
  const opened = await openEnvelope(envelope, {
    trustedKeys: [{ providerId: "test.interop", keyId: "escrow" }],
    unwrap: unwrapper(calls),
  });
  assert.equal(new TextDecoder().decode(opened), "forged");
  assert.deepEqual(calls, [["escrow", "1", "escrow"]]);
});

test("JS-1: each key version is tried once, and a pinned version is enforced", async () => {
  const duplicate = { keyId: "orders", keyVersion: "1", wrappedKey: new Uint8Array(28) };
  const { envelope } = await craft({
    keks: KEKS,
    recipients: [duplicate, duplicate, duplicate, { keyId: "orders", keyVersion: "1" }],
  });
  const calls = [];
  await assert.rejects(
    openEnvelope(envelope, { trustedKeys: TRUSTED, unwrap: unwrapper(calls) }),
  );
  assert.equal(calls.length, 1);
  const pinned = [{ providerId: "test.interop", keyId: "orders", keyVersion: "2" }];
  await rejectsWith(
    openEnvelope(envelope, { trustedKeys: pinned, unwrap: unwrapper() }),
    "KEY_NOT_FOUND",
  );
});

test("JS-1: a policy refusal ends the open; other failures try the next key", async () => {
  const { envelope } = await craft({
    keks: KEKS,
    recipients: [
      { keyId: "orders", keyVersion: "1" },
      { keyId: "escrow", keyVersion: "1" },
    ],
  });
  const trusted = [...TRUSTED, { providerId: "test.interop", keyId: "escrow" }];
  const refusing = async () => {
    throw Object.assign(new Error("denied"), { code: "POLICY_DENIED" });
  };
  await assert.rejects(
    openEnvelope(envelope, { trustedKeys: trusted, unwrap: refusing }),
    (error) => error.code === "POLICY_DENIED",
  );
  let first = true;
  const flaky = async (...args) => {
    if (first) {
      first = false;
      throw Object.assign(new Error("unavailable"), { code: "PROVIDER_UNAVAILABLE" });
    }
    return unwrapper()(...args);
  };
  await openEnvelope(envelope, { trustedKeys: trusted, unwrap: flaky });
  for (const trustedKeys of [undefined, [], [{ providerId: "x" }], [null], ["k"]]) {
    await assert.rejects(openEnvelope(envelope, { trustedKeys, unwrap: refusing }), TypeError);
  }
  await assert.rejects(
    openEnvelope(envelope, {
      trustedKeys: [{ providerId: "a.b", keyId: "k", keyVersion: 1 }],
      unwrap: refusing,
    }),
    TypeError,
  );
});

test("JS-2: a limit that is not a non-negative integer is refused", async () => {
  const { envelope } = await craft({ keks: KEKS, recipients: [{ keyId: "orders", keyVersion: "1" }] });
  for (const limits of [
    { maxRecipients: undefined },
    { maxRecipients: "4" },
    { maxRecipients: Number.NaN },
    { maxRecipients: -1 },
    { maxRecipients: 1.5 },
    { maxRecipient: 4 },
    null,
  ]) {
    assert.throws(() => readPrefix(envelope, limits), TypeError);
    await assert.rejects(
      openEnvelope(envelope, { trustedKeys: TRUSTED, unwrap: unwrapper(), limits }),
      TypeError,
    );
  }
  // A valid limit above the hard ceiling is held to the ceiling.
  assert.equal(readPrefix(envelope, { maxRecipients: 1_000 }).recipients.length, 1);
});

test("JS-3: every profile is held to the plaintext limit, before decryption", async () => {
  const plaintext = new Uint8Array(100);
  for (const profile of [1, 2]) {
    const { envelope } = await craft({
      keks: KEKS,
      profile,
      chunkSize: 16,
      plaintext,
      recipients: [{ keyId: "orders", keyVersion: "1" }],
    });
    const open = (maxPlaintextBytes) =>
      openEnvelope(envelope, {
        trustedKeys: TRUSTED,
        unwrap: unwrapper(),
        limits: { maxPlaintextBytes },
      });
    await rejectsWith(open(99), "LIMIT_EXCEEDED");
    assert.equal((await open(100)).length, 100);
  }
});

test("JS-3: many records are joined without exhausting the call stack", async () => {
  const plaintext = new Uint8Array(150_000);
  const { envelope } = await craft({
    keks: KEKS,
    chunkSize: 1,
    plaintext,
    recipients: [{ keyId: "orders", keyVersion: "1" }],
  });
  const opened = await openEnvelope(envelope, { trustedKeys: TRUSTED, unwrap: unwrapper() });
  assert.equal(opened.length, plaintext.length);
});

test("JS-3: CBOR item budget and very large suite identifiers match Python", async () => {
  const many = Array.from({ length: 17_000 }, (_, index) => [cUint(1000 + index), cUint(0)]);
  assert.throws(() => decodeCbor(cMap(many)), (error) => error.code === "FORMAT_INVALID");
  assert.equal(decodeCbor(cMap(many.slice(0, 100))).size, 100);
  const { envelope } = await craft({
    keks: KEKS,
    suite: 2n ** 60n,
    recipients: [{ keyId: "orders", keyVersion: "1" }],
  });
  assert.throws(() => readPrefix(envelope), (error) => error.code === "FORMAT_UNSUPPORTED");
});

test("JS-4: lone surrogates are refused in contexts", () => {
  for (const context of [
    { tenant: "\ud800" },
    { "\udc00": "x" },
    [["tenant", "a\udbff"]],
  ]) {
    assert.throws(() => canonicalContext(context), TypeError);
  }
  assert.ok(canonicalContext({ tenant: "🔐 vault" }).length > 0);
});

test("JS-5: the sealer refuses what no reader would open", async () => {
  const wrap = (fields) => async () => ({
    providerId: "test.js",
    keyId: "k",
    keyVersion: "1",
    wrappingAlgorithm: "test",
    wrappedKey: new Uint8Array(32),
    ...fields,
  });
  const many = Object.fromEntries(Array.from({ length: 33 }, (_, index) => [`k${index}`, "v"]));
  for (const fields of [
    { providerId: "AWS_KMS" },
    { providerId: "com.Example.kms" },
    { providerId: "single" },
    { metadata: { note: "line\nbreak" } },
    { metadata: { "": "empty key" } },
    { metadata: many },
    { keyId: "lone \ud800" },
  ]) {
    await assert.rejects(
      sealEnvelope(new Uint8Array(1), { recipients: [wrap(fields)], policyId: "p" }),
      RangeError,
    );
  }
  await assert.rejects(
    sealEnvelope(new Uint8Array(1), { recipients: [wrap({})], policyId: "p\udfff" }),
    RangeError,
  );
  // An entry too large for any reader is caught by the final self-check.
  await assert.rejects(
    sealEnvelope(new Uint8Array(1), {
      recipients: [wrap({ wrappedKey: new Uint8Array(70_000) })],
      policyId: "p",
    }),
    /would not be readable: LIMIT_EXCEEDED/,
  );
  // Metadata that is valid is kept, including an empty value and DEL.
  const sealed = await sealEnvelope(new Uint8Array(1), {
    recipients: [wrap({ metadata: { region: "", mark: "\u007f" } })],
    policyId: "p",
  });
  assert.deepEqual(readPrefix(sealed).recipients[0].metadata, { mark: "\u007f", region: "" });
});
