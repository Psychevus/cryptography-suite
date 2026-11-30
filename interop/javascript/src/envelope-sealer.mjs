// SPDX-License-Identifier: MIT
//
// Seals one-shot envelopes in format v4.0 (specification section 8.1), with
// WebCrypto only. Recipients are caller-supplied wrap functions, so any key
// service SDK or HPKE library can wrap the data key; the sealer never sees
// a key-encryption key.

import {
  EnvelopeError,
  HARD_LIMITS,
  canonicalContext,
  deriveKeySchedule,
  headerDigest,
  readPrefix,
} from "./envelope-reader.mjs";

const MAGIC = [0x89, 0x43, 0x53, 0x45];
const MAX_CHUNK_SIZE = 4 * 1024 * 1024;
const MAX_ONE_SHOT_PLAINTEXT = 64 * 1024 * 1024;
const MAX_CREATED_AT = 253402300799;
const MAX_RECIPIENTS = 32;
const PROFILE_ONE_SHOT = 1;
const SUITE_1 = 1;
const CONTEXT_LABEL = new TextEncoder().encode("cryptography-suite/v4 context\u0000");
const RECIPIENTS_LABEL = new TextEncoder().encode("cryptography-suite/v4 recipients\u0000");
const RECORD_LABEL = new TextEncoder().encode("cryptography-suite/v4 record\u0000");
const PROVIDER_LABEL = /^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_METADATA_ENTRIES = 32;
const MAX_METADATA_TEXT = 1024;

function concat(...parts) {
  return concatAll(parts);
}

// Joins any number of parts; never spreads them as call arguments.
function concatAll(parts) {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u64(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

// --- Deterministic CBOR encoding (section 3) -------------------------------

function head(major, value) {
  const big = BigInt(value);
  const type = major << 5;
  if (big < 24n) return Uint8Array.of(type | Number(big));
  if (big < 0x100n) return Uint8Array.of(type | 24, Number(big));
  if (big < 0x10000n) {
    const out = Uint8Array.of(type | 25, 0, 0);
    new DataView(out.buffer).setUint16(1, Number(big));
    return out;
  }
  if (big < 0x100000000n) {
    const out = new Uint8Array(5);
    out[0] = type | 26;
    new DataView(out.buffer).setUint32(1, Number(big));
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = type | 27;
  new DataView(out.buffer).setBigUint64(1, big);
  return out;
}

const cborUint = (value) => head(0, value);
const cborBytes = (value) => concat(head(2, value.length), value);
const cborText = (value) => {
  const bytes = new TextEncoder().encode(value);
  return concat(head(3, bytes.length), bytes);
};
const cborArray = (items) => concat(head(4, items.length), ...items);

/** A map from already-encoded keys to encoded values, in canonical order. */
function cborMap(entries) {
  const sorted = [...entries].sort(([left], [right]) => {
    const length = Math.min(left.length, right.length);
    for (let index = 0; index < length; index += 1) {
      if (left[index] !== right[index]) return left[index] - right[index];
    }
    return left.length - right.length;
  });
  return concat(head(5, sorted.length), ...sorted.flat());
}

// --- Cryptography ----------------------------------------------------------

async function hmacSha256(key, ...parts) {
  const handle = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", handle, concat(...parts)));
}

function validateText(value, name, maximum, { allowDelete = false, minimum = 1 } = {}) {
  if (typeof value !== "string") throw new TypeError(`${name} must be a string`);
  const length = [...value].length;
  const controls = allowDelete ? /[\u0000-\u001f]/u : /[\u0000-\u001f\u007f]/u;
  if (
    !value.isWellFormed() ||
    length < minimum ||
    length > maximum ||
    controls.test(value)
  ) {
    throw new RangeError(
      `${name} must be ${minimum}..${maximum} well-formed characters without controls`,
    );
  }
}

// The reader's rules (sections 4 and 7), applied before anything is emitted.
function validateProviderId(value) {
  validateText(value, "providerId", 253);
  const labels = value.split(".");
  if (labels.length < 2 || !labels.every((label) => PROVIDER_LABEL.test(label))) {
    throw new RangeError("providerId must be lowercase reverse-DNS, such as com.example.kms");
  }
}

function encodeRecipient(entry) {
  validateProviderId(entry.providerId);
  validateText(entry.keyId, "keyId", 2048);
  validateText(entry.keyVersion, "keyVersion", 2048);
  validateText(entry.wrappingAlgorithm, "wrappingAlgorithm", 2048);
  if (!(entry.wrappedKey instanceof Uint8Array) || entry.wrappedKey.length === 0) {
    throw new TypeError("wrappedKey must be a non-empty Uint8Array");
  }
  const fields = [
    [cborUint(1), cborText(entry.providerId)],
    [cborUint(2), cborText(entry.keyId)],
    [cborUint(3), cborText(entry.keyVersion)],
    [cborUint(4), cborText(entry.wrappingAlgorithm)],
    [cborUint(5), cborBytes(entry.wrappedKey)],
  ];
  const metadata = Object.entries(entry.metadata ?? {});
  if (metadata.length > MAX_METADATA_ENTRIES) {
    throw new RangeError(`metadata holds at most ${MAX_METADATA_ENTRIES} entries`);
  }
  for (const [key, value] of metadata) {
    validateText(key, "metadata key", MAX_METADATA_TEXT);
    validateText(value, "metadata value", MAX_METADATA_TEXT, {
      allowDelete: true,
      minimum: 0,
    });
  }
  if (metadata.length > 0) {
    fields.push([
      cborUint(6),
      cborMap(metadata.map(([key, value]) => [cborText(key), cborText(value)])),
    ]);
  }
  return cborMap(fields);
}

/**
 * Seal `plaintext` as a one-shot envelope.
 *
 * @param plaintext  Uint8Array, at most 64 MiB.
 * @param options.context  Application context (object or [key, value] pairs).
 * @param options.recipients  Non-empty array of async
 *   (dek, protectedBytes) => { providerId, keyId, keyVersion,
 *   wrappingAlgorithm, wrappedKey, metadata? }. Each must bind the wrapped
 *   key to `protectedBytes` (specification section 7). The first is the
 *   primary recipient.
 * @param options.policyId  The sealing policy's identifier.
 * @param options.chunkSize  Plaintext bytes per record (default 64 KiB).
 * @param options.createdAt  Optional creation time in Unix seconds.
 */
export async function sealEnvelope(
  plaintext,
  { context = {}, recipients, policyId, chunkSize = 64 * 1024, createdAt = null } = {},
) {
  if (!(plaintext instanceof Uint8Array)) throw new TypeError("plaintext must be a Uint8Array");
  if (plaintext.length > MAX_ONE_SHOT_PLAINTEXT) throw new RangeError("plaintext is too large");
  if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_CHUNK_SIZE) {
    throw new RangeError("chunkSize must be 1..4194304");
  }
  if (
    createdAt !== null &&
    (!Number.isInteger(createdAt) || createdAt < 0 || createdAt > MAX_CREATED_AT)
  ) {
    throw new RangeError("createdAt must be Unix seconds up to year 9999");
  }
  validateText(policyId, "policyId", 128);
  if (
    !Array.isArray(recipients) ||
    recipients.length === 0 ||
    recipients.length > MAX_RECIPIENTS ||
    !recipients.every((wrap) => typeof wrap === "function")
  ) {
    throw new TypeError("recipients must be 1..32 wrap functions");
  }

  // Section 8.1 step 3: fresh data key and message identifier.
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const messageId = crypto.getRandomValues(new Uint8Array(32));
  try {
    const schedule = await deriveKeySchedule(dek, messageId);
    const contextCommitment = await hmacSha256(
      schedule.contextKey,
      CONTEXT_LABEL,
      canonicalContext(context),
    );

    // Step 4: the protected header and protected bytes.
    const headerFields = [
      [cborUint(1), cborUint(SUITE_1)],
      [cborUint(2), cborBytes(messageId)],
      [cborUint(3), cborUint(chunkSize)],
      [cborUint(4), cborBytes(schedule.keyCommitment)],
      [cborUint(5), cborBytes(contextCommitment)],
      [cborUint(6), cborText(policyId)],
      [cborUint(7), cborArray([])],
      [cborUint(9), cborUint(plaintext.length)],
    ];
    if (createdAt !== null) headerFields.push([cborUint(8), cborUint(createdAt)]);
    const header = cborMap(headerFields);
    const preamble = new Uint8Array(16);
    preamble.set(MAGIC, 0);
    preamble.set([4, 0, PROFILE_ONE_SHOT, 0], 4);
    const view = new DataView(preamble.buffer);
    view.setUint32(8, header.length);
    const protectedBytes = concat(preamble.subarray(0, 12), header);
    const digest = await headerDigest(protectedBytes);

    // Step 5: one wrap per recipient, primary first, then the MAC.
    const entries = [];
    for (const wrap of recipients) {
      entries.push(encodeRecipient(await wrap(dek.slice(), protectedBytes)));
    }
    const recipientList = cborArray(entries);
    const mac = await hmacSha256(schedule.recipientsKey, RECIPIENTS_LABEL, digest, recipientList);
    const recipientSection = cborMap([
      [cborUint(1), recipientList],
      [cborUint(2), cborBytes(mac)],
    ]);
    view.setUint32(12, recipientSection.length);

    // Step 6: records (section 6.5).
    const aesKey = await crypto.subtle.importKey(
      "raw",
      schedule.contentKey,
      "AES-GCM",
      false,
      ["encrypt"],
    );
    const records = [];
    const count = Math.max(1, Math.ceil(plaintext.length / chunkSize));
    for (let index = 0; index < count; index += 1) {
      const final = index === count - 1;
      const chunk = plaintext.subarray(index * chunkSize, (index + 1) * chunkSize);
      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: concat(new Uint8Array(4), u64(index)),
            additionalData: concat(RECORD_LABEL, digest, u64(index), Uint8Array.of(final ? 1 : 0)),
            tagLength: 128,
          },
          aesKey,
          chunk,
        ),
      );
      const recordHeader = new Uint8Array(5);
      recordHeader[0] = final ? 1 : 0;
      new DataView(recordHeader.buffer).setUint32(1, ciphertext.length);
      records.push(recordHeader, ciphertext);
    }
    const envelope = concatAll([preamble, header, recipientSection, ...records]);
    // Never return an envelope a reader would refuse (section 8.1).
    try {
      readPrefix(envelope, HARD_LIMITS);
    } catch (error) {
      if (error instanceof EnvelopeError) {
        throw new RangeError(`the envelope would not be readable: ${error.code}`);
      }
      throw error;
    }
    return envelope;
  } finally {
    dek.fill(0);
  }
}
