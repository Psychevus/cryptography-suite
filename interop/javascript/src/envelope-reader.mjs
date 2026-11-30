// SPDX-License-Identifier: MIT
//
// An independent reader for cryptography-suite envelope format v4.0, written
// from docs/v4/spec/envelope-format.md only. It has no dependencies: every
// primitive comes from WebCrypto (globalThis.crypto.subtle), so the same code
// runs in Node.js, Deno, Bun, Cloudflare Workers, and browsers.
//
// The reader never unwraps data keys itself. The caller supplies `unwrap`,
// which receives each recipient and the envelope's protected bytes and
// returns the 32-byte data key (or undefined when the recipient is not one it
// can handle), so any key service SDK or HPKE implementation plugs in.
//
// The caller also names the keys it trusts (`trustedKeys`). Only a recipient
// that names one of them ever reaches `unwrap`, so an envelope cannot choose
// the key that opens it (specification section 8.2, step 2).

const MAGIC = [0x89, 0x43, 0x53, 0x45];
const MAJOR_VERSION = 4;
const PROFILES = new Map([
  [1, "one-shot"],
  [2, "streaming"],
]);
const PREAMBLE_LENGTH = 16;
const PROTECTED_PREAMBLE_LENGTH = 12;
const SUITE_1 = 1;
const TAG_LENGTH = 16;
const RECORD_HEADER_LENGTH = 5;
const MIN_CHUNK_SIZE = 1;
const MAX_CHUNK_SIZE = 4 * 1024 * 1024;
const MAX_CREATED_AT = 253402300799;
const MAX_ONE_SHOT_PLAINTEXT = 64 * 1024 * 1024;
const MAX_RECORDS = 2 ** 32 - 1;
const MAX_NESTING_DEPTH = 8;
const MAX_MAP_ENTRIES = 128;
const MAX_TEXT_FIELD = 2048;
const MAX_POLICY_ID_LENGTH = 128;
const MAX_METADATA_ENTRIES = 32;
const MAX_METADATA_TEXT = 1024;
const HARD = Object.freeze({
  maxHeaderBytes: 1024 * 1024,
  maxContextBytes: 1024 * 1024,
  maxRecipients: 32,
  maxRecipientEntryBytes: 64 * 1024,
  maxPlaintextBytes: MAX_ONE_SHOT_PLAINTEXT,
  maxChunkSize: MAX_CHUNK_SIZE,
});

/** The hard ceilings of specification section 9; no policy may exceed them. */
export const HARD_LIMITS = HARD;

// The same item budget as the Python reader's, per decoded map.
const MAX_CBOR_ITEMS = 4 * MAX_MAP_ENTRIES * (HARD.maxRecipients + 1);
// Refusals by the caller's own policy end an open; others try the next key.
const FINAL_CODES = new Set(["POLICY_DENIED", "POLICY_INVALID", "LEGACY_DENIED"]);

/** The default policy's limits (specification section 9). */
export const DEFAULT_LIMITS = Object.freeze({
  maxHeaderBytes: 64 * 1024,
  maxContextBytes: 64 * 1024,
  maxRecipients: 4,
  maxRecipientEntryBytes: 16 * 1024,
  maxPlaintextBytes: 16 * 1024 * 1024,
  maxChunkSize: 1024 * 1024,
});

const KEY_SCHEDULE_INFO = utf8("cryptography-suite/v4 suite-1 key-schedule");
const CONTEXT_LABEL = utf8("cryptography-suite/v4 context\u0000");
const RECIPIENTS_LABEL = utf8("cryptography-suite/v4 recipients\u0000");
const RECORD_LABEL = utf8("cryptography-suite/v4 record\u0000");
const PROVIDER_LABEL = /^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const H = Object.freeze({
  SUITE: 1,
  MESSAGE_ID: 2,
  CHUNK_SIZE: 3,
  KEY_COMMITMENT: 4,
  CONTEXT_COMMITMENT: 5,
  POLICY_ID: 6,
  CRITICAL: 7,
  CREATED_AT: 8,
  PLAINTEXT_LENGTH: 9,
});
const KNOWN_HEADER_LABELS = new Set(Object.values(H));
const REQUIRED_HEADER_LABELS = [1, 2, 3, 4, 5, 6, 7];
const REQUIRED_RECIPIENT_LABELS = [1, 2, 3, 4, 5];

/** Stable error codes of specification section 10. */
export const ERROR_CODES = Object.freeze([
  "FORMAT_INVALID",
  "FORMAT_UNSUPPORTED",
  "LIMIT_EXCEEDED",
  "CRITICAL_FIELD_UNSUPPORTED",
  "TRAILING_DATA",
  "AUTHENTICATION_FAILED",
  "CONTEXT_MISMATCH",
  "KEY_NOT_FOUND",
]);

// Authentication and context failures share one message (section 10).
const OPAQUE_MESSAGE = "the envelope could not be authenticated";

export class EnvelopeError extends Error {
  constructor(code) {
    super(
      code === "AUTHENTICATION_FAILED" || code === "CONTEXT_MISMATCH"
        ? OPAQUE_MESSAGE
        : `envelope rejected: ${code}`,
    );
    this.name = "EnvelopeError";
    this.code = code;
  }
}

const fail = (code) => {
  throw new EnvelopeError(code);
};

function utf8(text) {
  return new TextEncoder().encode(text);
}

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

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

function compareBytes(left, right) {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return left.length - right.length;
}

function codePoints(text) {
  let count = 0;
  for (const _ of text) count += 1;
  return count;
}

function hasControl(text, { allowDelete = false } = {}) {
  for (const character of text) {
    const code = character.codePointAt(0);
    if (code < 0x20 || (!allowDelete && code === 0x7f)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Deterministic CBOR (section 3)

class CborText {
  constructor(value) {
    this.value = value;
  }
}

/** Decode one deterministic CBOR item that spans all of `bytes`. */
export function decodeCbor(bytes, maxItems = MAX_CBOR_ITEMS) {
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let position = 0;
  let items = 0;

  const need = (count) => {
    if (position + count > bytes.length) fail("FORMAT_INVALID");
  };

  const readArgument = (additional) => {
    if (additional < 24) return additional;
    const widths = { 24: 1, 25: 2, 26: 4, 27: 8 };
    const width = widths[additional];
    if (width === undefined) fail("FORMAT_INVALID"); // reserved or indefinite
    need(width);
    let value = 0n;
    for (let index = 0; index < width; index += 1) {
      value = (value << 8n) | BigInt(bytes[position + index]);
    }
    position += width;
    // Shortest form only.
    const minimum = { 1: 24n, 2: 0x100n, 4: 0x10000n, 8: 0x100000000n }[width];
    if (value < minimum) fail("FORMAT_INVALID");
    return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
  };

  const readItem = (depth) => {
    if (depth > MAX_NESTING_DEPTH) fail("FORMAT_INVALID");
    items += 1;
    if (items > maxItems) fail("FORMAT_INVALID");
    need(1);
    const initial = bytes[position];
    position += 1;
    const major = initial >> 5;
    const argument = readArgument(initial & 0x1f);
    switch (major) {
      case 0:
        return argument;
      case 2: {
        if (typeof argument !== "number") fail("FORMAT_INVALID");
        need(argument);
        const value = bytes.slice(position, position + argument);
        position += argument;
        return value;
      }
      case 3: {
        if (typeof argument !== "number") fail("FORMAT_INVALID");
        need(argument);
        let text;
        try {
          text = decoder.decode(bytes.subarray(position, position + argument));
        } catch {
          fail("FORMAT_INVALID");
        }
        position += argument;
        return new CborText(text);
      }
      case 4: {
        if (typeof argument !== "number" || argument > bytes.length) {
          fail("FORMAT_INVALID");
        }
        const items = [];
        // The encoded span of each item, for per-entry size limits.
        const spans = [];
        for (let index = 0; index < argument; index += 1) {
          const start = position;
          items.push(readItem(depth + 1));
          spans.push([start, position]);
        }
        Object.defineProperty(items, "spans", { value: spans });
        return items;
      }
      case 5: {
        if (typeof argument !== "number" || argument > bytes.length) {
          fail("FORMAT_INVALID");
        }
        const map = new Map();
        let previous = null;
        for (let index = 0; index < argument; index += 1) {
          const keyStart = position;
          const key = readItem(depth + 1);
          const encodedKey = bytes.subarray(keyStart, position);
          if (!(typeof key === "number" || typeof key === "bigint" || key instanceof CborText)) {
            fail("FORMAT_INVALID");
          }
          // Strictly increasing encoded keys: ordered and without duplicates.
          if (previous !== null && compareBytes(previous, encodedKey) >= 0) {
            fail("FORMAT_INVALID");
          }
          previous = encodedKey;
          const mapKey = key instanceof CborText ? `t:${key.value}` : `u:${key}`;
          const valueStart = position;
          const value = readItem(depth + 1);
          map.set(mapKey, { key, value, span: [valueStart, position] });
        }
        return map;
      }
      default:
        // Negative integers, tags, floats, and simple values.
        fail("FORMAT_INVALID");
    }
    return undefined;
  };

  const value = readItem(0);
  if (position !== bytes.length) fail("FORMAT_INVALID");
  return value;
}

function head(major, value) {
  if (value < 24) return Uint8Array.of((major << 5) | value);
  if (value < 0x100) return Uint8Array.of((major << 5) | 24, value);
  if (value < 0x10000) return Uint8Array.of((major << 5) | 25, value >> 8, value & 0xff);
  const out = new Uint8Array(5);
  out[0] = (major << 5) | 26;
  new DataView(out.buffer).setUint32(1, value);
  return out;
}

function encodeText(text) {
  const bytes = utf8(text);
  return concat(head(3, bytes.length), bytes);
}

/**
 * The canonical context (section 6.3): a deterministic CBOR map of NFC text
 * keys to NFC text or byte strings. `context` is a plain object or an array
 * of `[key, value]` pairs; values are strings or Uint8Arrays.
 */
export function canonicalContext(context = {}) {
  const pairs = Array.isArray(context) ? context : Object.entries(context);
  const entries = new Map();
  for (const [rawKey, rawValue] of pairs) {
    if (typeof rawKey !== "string" || rawKey.length === 0) {
      throw new TypeError("context keys must be non-empty strings");
    }
    // A lone surrogate would become U+FFFD, so two different contexts would
    // share one encoding.
    if (!rawKey.isWellFormed() || (typeof rawValue === "string" && !rawValue.isWellFormed())) {
      throw new TypeError("context keys and values must be well-formed Unicode");
    }
    const key = rawKey.normalize("NFC");
    if (entries.has(key)) throw new TypeError("context keys must be unique after NFC");
    let encodedValue;
    if (typeof rawValue === "string") {
      encodedValue = encodeText(rawValue.normalize("NFC"));
    } else if (rawValue instanceof Uint8Array) {
      encodedValue = concat(head(2, rawValue.length), rawValue);
    } else {
      throw new TypeError("context values must be strings or Uint8Arrays");
    }
    entries.set(key, [encodeText(key), encodedValue]);
  }
  const sorted = [...entries.values()].sort((left, right) => compareBytes(left[0], right[0]));
  return concatAll([head(5, sorted.length), ...sorted.flat()]);
}

// ---------------------------------------------------------------------------
// Parsing (sections 2, 4, 5)

function field(map, label) {
  return map.get(`u:${label}`)?.value;
}

function uint(value) {
  if (typeof value !== "number") fail("FORMAT_INVALID");
  return value;
}

function fixedBytes(value, length) {
  if (!(value instanceof Uint8Array) || value.length !== length) fail("FORMAT_INVALID");
  return value;
}

function text(value, maximum = MAX_TEXT_FIELD) {
  if (!(value instanceof CborText)) fail("FORMAT_INVALID");
  const length = codePoints(value.value);
  if (length < 1 || length > maximum || hasControl(value.value)) fail("FORMAT_INVALID");
  return value.value;
}

function decodeMap(bytes) {
  const value = decodeCbor(bytes);
  if (!(value instanceof Map)) fail("FORMAT_INVALID");
  if (value.size > MAX_MAP_ENTRIES) fail("LIMIT_EXCEEDED");
  return value;
}

function effectiveLimits(limits) {
  if (limits === null || typeof limits !== "object") {
    throw new TypeError("limits must be an object");
  }
  const merged = { ...DEFAULT_LIMITS };
  for (const [name, value] of Object.entries(limits)) {
    if (!Object.hasOwn(HARD, name)) throw new TypeError(`unknown limit: ${name}`);
    // A missing or non-numeric value must never disable a limit.
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(`${name} must be a non-negative integer`);
    }
    merged[name] = Math.min(value, HARD[name]);
  }
  return merged;
}

function parseHeader(bytes, profile, limits) {
  const map = decodeMap(bytes);
  for (const entry of map.values()) {
    if (typeof entry.key !== "number" && typeof entry.key !== "bigint") fail("FORMAT_INVALID");
  }
  if (!REQUIRED_HEADER_LABELS.every((label) => map.has(`u:${label}`))) fail("FORMAT_INVALID");

  const rawCritical = field(map, H.CRITICAL);
  if (!Array.isArray(rawCritical)) fail("FORMAT_INVALID");
  const critical = rawCritical.map((item) => {
    if (typeof item !== "number" && typeof item !== "bigint") fail("FORMAT_INVALID");
    return item;
  });
  for (let index = 1; index < critical.length; index += 1) {
    if (!(critical[index - 1] < critical[index])) fail("FORMAT_INVALID");
  }
  for (const label of critical) {
    if (KNOWN_HEADER_LABELS.has(Number(label)) || !map.has(`u:${label}`)) {
      fail("FORMAT_INVALID");
    }
  }
  if (critical.length > 0) fail("CRITICAL_FIELD_UNSUPPORTED");

  // A suite identifier beyond 2^53 is a suite this reader does not know.
  const suite = field(map, H.SUITE);
  if (typeof suite === "bigint" || uint(suite) !== SUITE_1) fail("FORMAT_UNSUPPORTED");
  const chunkSize = uint(field(map, H.CHUNK_SIZE));
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) fail("FORMAT_INVALID");
  if (chunkSize > limits.maxChunkSize) fail("LIMIT_EXCEEDED");

  let createdAt = null;
  if (map.has(`u:${H.CREATED_AT}`)) {
    createdAt = uint(field(map, H.CREATED_AT));
    if (createdAt > MAX_CREATED_AT) fail("FORMAT_INVALID");
  }
  let plaintextLength = null;
  if (profile === 1) {
    if (!map.has(`u:${H.PLAINTEXT_LENGTH}`)) fail("FORMAT_INVALID");
    plaintextLength = uint(field(map, H.PLAINTEXT_LENGTH));
    if (plaintextLength > MAX_ONE_SHOT_PLAINTEXT) fail("FORMAT_INVALID");
    if (plaintextLength > limits.maxPlaintextBytes) fail("LIMIT_EXCEEDED");
  } else if (map.has(`u:${H.PLAINTEXT_LENGTH}`)) {
    fail("FORMAT_INVALID");
  }
  return {
    suiteId: SUITE_1,
    messageId: fixedBytes(field(map, H.MESSAGE_ID), 32),
    chunkSize,
    keyCommitment: fixedBytes(field(map, H.KEY_COMMITMENT), 32),
    contextCommitment: fixedBytes(field(map, H.CONTEXT_COMMITMENT), 32),
    policyId: text(field(map, H.POLICY_ID), MAX_POLICY_ID_LENGTH),
    createdAt,
    plaintextLength,
  };
}

function validateProviderId(value) {
  if (!(value instanceof CborText)) fail("FORMAT_INVALID");
  const id = value.value;
  const labels = id.split(".");
  if (
    id.length < 1 ||
    id.length > 253 ||
    labels.length < 2 ||
    !labels.every((label) => PROVIDER_LABEL.test(label))
  ) {
    fail("FORMAT_INVALID");
  }
  return id;
}

function parseRecipient(entry, limits, encodedLength) {
  if (!(entry instanceof Map)) fail("FORMAT_INVALID");
  const allowed = new Set(["u:1", "u:2", "u:3", "u:4", "u:5", "u:6"]);
  if (
    !REQUIRED_RECIPIENT_LABELS.every((label) => entry.has(`u:${label}`)) ||
    ![...entry.keys()].every((key) => allowed.has(key))
  ) {
    fail("FORMAT_INVALID");
  }
  const providerId = validateProviderId(field(entry, 1));
  const wrappedKey = field(entry, 5);
  if (!(wrappedKey instanceof Uint8Array) || wrappedKey.length === 0) fail("FORMAT_INVALID");
  const metadata = {};
  if (entry.has("u:6")) {
    const raw = field(entry, 6);
    if (!(raw instanceof Map) || raw.size === 0 || raw.size > MAX_METADATA_ENTRIES) {
      fail("FORMAT_INVALID");
    }
    for (const { key, value } of raw.values()) {
      if (
        !(value instanceof CborText) ||
        codePoints(value.value) > MAX_METADATA_TEXT ||
        hasControl(value.value, { allowDelete: true })
      ) {
        fail("FORMAT_INVALID");
      }
      metadata[text(key, MAX_METADATA_TEXT)] = value.value;
    }
  }
  const recipient = Object.freeze({
    providerId,
    keyId: text(field(entry, 2)),
    keyVersion: text(field(entry, 3)),
    wrappingAlgorithm: text(field(entry, 4)),
    wrappedKey,
    metadata: Object.freeze(metadata),
  });
  if (encodedLength > limits.maxRecipientEntryBytes) fail("LIMIT_EXCEEDED");
  return recipient;
}

function parseRecipients(bytes, limits) {
  const map = decodeMap(bytes);
  if (map.size !== 2 || !map.has("u:1") || !map.has("u:2")) fail("FORMAT_INVALID");
  const list = field(map, 1);
  if (!Array.isArray(list) || list.length === 0) fail("FORMAT_INVALID");
  if (list.length > limits.maxRecipients) fail("LIMIT_EXCEEDED");
  // The MAC covers the deterministic encoding of label 1's value, which,
  // because decoding enforced determinism, is exactly the bytes it spans.
  const [listStart, listEnd] = map.get("u:1").span;
  const listBytes = bytes.subarray(listStart, listEnd);
  const recipients = list.map((entry, index) => {
    const [start, end] = list.spans[index];
    return parseRecipient(entry, limits, end - start);
  });
  return { recipients, listBytes, mac: fixedBytes(field(map, 2), 32) };
}

/**
 * Parse an envelope's preamble, protected header, and recipient section
 * (open step 1). No cryptography is performed and nothing is authenticated.
 */
export function readPrefix(envelope, limits = {}) {
  const bytes = asBytes(envelope);
  const effective = effectiveLimits(limits);
  if (bytes.length < PREAMBLE_LENGTH) fail("FORMAT_INVALID");
  if (!MAGIC.every((value, index) => bytes[index] === value)) fail("FORMAT_INVALID");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const major = bytes[4];
  const minor = bytes[5];
  const profile = bytes[6];
  const flags = bytes[7];
  if (major !== MAJOR_VERSION || flags !== 0 || !PROFILES.has(profile)) {
    fail("FORMAT_UNSUPPORTED");
  }
  const headerLength = view.getUint32(8);
  const recipientsLength = view.getUint32(12);
  if (headerLength === 0 || recipientsLength === 0) fail("FORMAT_INVALID");
  if (headerLength > effective.maxHeaderBytes) fail("LIMIT_EXCEEDED");
  if (recipientsLength > effective.maxRecipients * effective.maxRecipientEntryBytes + 64) {
    fail("LIMIT_EXCEEDED");
  }
  const headerEnd = PREAMBLE_LENGTH + headerLength;
  const prefixLength = headerEnd + recipientsLength;
  if (bytes.length < headerEnd) fail("FORMAT_INVALID");
  const headerBytes = bytes.subarray(PREAMBLE_LENGTH, headerEnd);
  const header = parseHeader(headerBytes, profile, effective);
  if (bytes.length < prefixLength) fail("FORMAT_INVALID");
  const { recipients, listBytes, mac } = parseRecipients(
    bytes.subarray(headerEnd, prefixLength),
    effective,
  );
  return {
    profile: PROFILES.get(profile),
    minorVersion: minor,
    header,
    protectedBytes: concat(bytes.subarray(0, PROTECTED_PREAMBLE_LENGTH), headerBytes),
    recipients,
    recipientListBytes: listBytes,
    recipientsMac: mac,
    prefixLength,
  };
}

function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new TypeError("envelope must be a Uint8Array or ArrayBuffer");
}

// ---------------------------------------------------------------------------
// Cryptography (section 6), all through WebCrypto

function subtle() {
  const api = globalThis.crypto?.subtle;
  if (!api) throw new Error("WebCrypto (globalThis.crypto.subtle) is required");
  return api;
}

/** The suite-1 key schedule (section 6.2). */
export async function deriveKeySchedule(dek, messageId) {
  const material = await subtle().importKey("raw", dek, "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(
    await subtle().deriveBits(
      { name: "HKDF", hash: "SHA-512", salt: messageId, info: KEY_SCHEDULE_INFO },
      material,
      128 * 8,
    ),
  );
  return {
    contentKey: okm.slice(0, 32),
    keyCommitment: okm.slice(32, 64),
    contextKey: okm.slice(64, 96),
    recipientsKey: okm.slice(96, 128),
  };
}

async function hmacSha256(key, ...parts) {
  const handle = await subtle().importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await subtle().sign("HMAC", handle, concat(...parts)));
}

/** SHA-512 of the protected bytes (section 6.4). */
export async function headerDigest(protectedBytes) {
  return new Uint8Array(await subtle().digest("SHA-512", protectedBytes));
}

async function decryptRecord(aesKey, digest, index, final, ciphertext) {
  const nonce = concat(new Uint8Array(4), u64(index));
  const aad = concat(RECORD_LABEL, digest, u64(index), Uint8Array.of(final ? 1 : 0));
  try {
    return new Uint8Array(
      await subtle().decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        aesKey,
        ciphertext,
      ),
    );
  } catch {
    fail("AUTHENTICATION_FAILED");
  }
  return undefined;
}

function trustedKeyList(trustedKeys) {
  if (!Array.isArray(trustedKeys) || trustedKeys.length === 0) {
    throw new TypeError("trustedKeys must name at least one key");
  }
  return trustedKeys.map((key) => {
    if (
      key === null ||
      typeof key !== "object" ||
      typeof key.providerId !== "string" ||
      typeof key.keyId !== "string" ||
      (key.keyVersion !== undefined && typeof key.keyVersion !== "string")
    ) {
      throw new TypeError("a trusted key is { providerId, keyId, keyVersion? } of strings");
    }
    return Object.freeze({
      providerId: key.providerId,
      keyId: key.keyId,
      keyVersion: key.keyVersion,
    });
  });
}

function trustedFor(recipient, trusted) {
  return trusted.find(
    (key) =>
      key.providerId === recipient.providerId &&
      key.keyId === recipient.keyId &&
      (key.keyVersion === undefined || key.keyVersion === recipient.keyVersion),
  );
}

/**
 * Open and fully verify an envelope (section 8.2) and return its plaintext.
 *
 * @param envelope  Uint8Array or ArrayBuffer holding the whole envelope.
 * @param options.context  The application context (object or pairs).
 * @param options.trustedKeys  The keys this reader trusts: a non-empty array
 *   of { providerId, keyId, keyVersion? }. A recipient that names no trusted
 *   key never reaches `unwrap`; a keyVersion pins one version. Name keys as
 *   envelopes record them (a key service's canonical identifier, not an
 *   alias).
 * @param options.unwrap  async (recipient, protectedBytes, trustedKey) =>
 *   Uint8Array | undefined. Called at most once per (provider, key,
 *   version), and only for trusted recipients. Return the data key,
 *   undefined to skip, or throw: an error whose `code` is POLICY_DENIED,
 *   POLICY_INVALID, or LEGACY_DENIED ends the open; any other moves on to
 *   the next candidate.
 * @param options.limits  Policy limits; each may only lower section 9's.
 */
export async function openEnvelope(
  envelope,
  { context = {}, trustedKeys, unwrap, limits = {} } = {},
) {
  if (typeof unwrap !== "function") throw new TypeError("unwrap must be a function");
  const trusted = trustedKeyList(trustedKeys);
  const bytes = asBytes(envelope);
  const effective = effectiveLimits(limits);
  const canonical = canonicalContext(context);
  if (canonical.length > effective.maxContextBytes) fail("LIMIT_EXCEEDED");
  const prefix = readPrefix(bytes, limits);
  const { header } = prefix;

  // Open steps 2 and 3: only trusted recipients, each key version once;
  // the first whose data key passes the commitment is used.
  let schedule = null;
  let lastFailure = null;
  const attempted = new Set();
  for (const recipient of prefix.recipients) {
    const key = trustedFor(recipient, trusted);
    if (key === undefined) continue;
    const identity = JSON.stringify([
      recipient.providerId,
      recipient.keyId,
      recipient.keyVersion,
    ]);
    if (attempted.has(identity)) continue;
    attempted.add(identity);
    let dek;
    try {
      dek = await unwrap(recipient, prefix.protectedBytes, key);
    } catch (error) {
      if (FINAL_CODES.has(error?.code)) throw error;
      lastFailure = error;
      continue;
    }
    if (dek === undefined) continue;
    if (!(dek instanceof Uint8Array) || dek.length !== 32) {
      lastFailure = new EnvelopeError("AUTHENTICATION_FAILED");
      continue;
    }
    const candidate = await deriveKeySchedule(dek, header.messageId);
    if (constantTimeEqual(candidate.keyCommitment, header.keyCommitment)) {
      schedule = candidate;
      break;
    }
    lastFailure = new EnvelopeError("AUTHENTICATION_FAILED");
  }
  if (schedule === null) {
    if (lastFailure === null) fail("KEY_NOT_FOUND");
    throw lastFailure;
  }

  // Open step 3: recipient-manifest MAC, then the context commitment.
  const digest = await headerDigest(prefix.protectedBytes);
  const mac = await hmacSha256(
    schedule.recipientsKey,
    RECIPIENTS_LABEL,
    digest,
    prefix.recipientListBytes,
  );
  if (!constantTimeEqual(mac, prefix.recipientsMac)) fail("AUTHENTICATION_FAILED");
  const commitment = await hmacSha256(schedule.contextKey, CONTEXT_LABEL, canonical);
  if (!constantTimeEqual(commitment, header.contextCommitment)) fail("CONTEXT_MISMATCH");

  // Open step 4: every record, in order, before anything is returned.
  const aesKey = await subtle().importKey("raw", schedule.contentKey, "AES-GCM", false, [
    "decrypt",
  ]);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const parts = [];
  let total = 0;
  let position = prefix.prefixLength;
  for (let index = 0; ; index += 1) {
    if (index >= MAX_RECORDS) fail("LIMIT_EXCEEDED");
    if (position + RECORD_HEADER_LENGTH > bytes.length) fail("FORMAT_INVALID");
    const type = bytes[position];
    const length = view.getUint32(position + 1);
    if (type !== 0 && type !== 1) fail("FORMAT_INVALID");
    if (length < TAG_LENGTH) fail("FORMAT_INVALID");
    const final = type === 1;
    const plaintextLength = length - TAG_LENGTH;
    if (final ? plaintextLength > header.chunkSize : plaintextLength !== header.chunkSize) {
      fail("FORMAT_INVALID");
    }
    if (final && plaintextLength === 0 && index !== 0) fail("FORMAT_INVALID");
    // The same checks, in the same order, as the Python reader: every
    // profile is held to the policy's plaintext limit before decryption.
    total += plaintextLength;
    if (total > effective.maxPlaintextBytes) fail("LIMIT_EXCEEDED");
    if (header.plaintextLength !== null && total > header.plaintextLength) {
      fail("FORMAT_INVALID");
    }
    position += RECORD_HEADER_LENGTH;
    if (position + length > bytes.length) fail("FORMAT_INVALID");
    const plaintext = await decryptRecord(
      aesKey,
      digest,
      index,
      final,
      bytes.subarray(position, position + length),
    );
    position += length;
    parts.push(plaintext);
    if (final) break;
  }
  if (position !== bytes.length) fail("TRAILING_DATA");
  if (header.plaintextLength !== null && total !== header.plaintextLength) {
    fail("FORMAT_INVALID");
  }
  return concatAll(parts);
}

/**
 * Unauthenticated metadata (section 8.3, without record framing): nothing
 * here is verified, and no key is needed.
 */
export function inspectEnvelope(envelope, limits = {}) {
  const prefix = readPrefix(envelope, limits);
  return Object.freeze({
    authenticationStatus: "not_verified",
    profile: prefix.profile,
    minorVersion: prefix.minorVersion,
    suiteId: prefix.header.suiteId,
    chunkSize: prefix.header.chunkSize,
    policyId: prefix.header.policyId,
    createdAt: prefix.header.createdAt,
    plaintextLength: prefix.header.plaintextLength,
    recipients: prefix.recipients.map((recipient) =>
      Object.freeze({
        providerId: recipient.providerId,
        keyId: recipient.keyId,
        keyVersion: recipient.keyVersion,
        wrappingAlgorithm: recipient.wrappingAlgorithm,
      }),
    ),
  });
}
