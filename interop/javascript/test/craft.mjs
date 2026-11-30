// Builds envelopes with full control over their structure, for tests of what
// a reader must refuse. Wraps like tests/fake_provider.py.
import { canonicalContext, deriveKeySchedule, headerDigest } from "../src/envelope-reader.mjs";

export const hex = (v) => Uint8Array.from(Buffer.from(v, "hex"));
export const toHex = (v) => Buffer.from(v).toString("hex");

export function concat(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function head(major, value) {
  const big = BigInt(value);
  const t = major << 5;
  if (big < 24n) return Uint8Array.of(t | Number(big));
  if (big < 0x100n) return Uint8Array.of(t | 24, Number(big));
  if (big < 0x10000n) {
    const o = Uint8Array.of(t | 25, 0, 0);
    new DataView(o.buffer).setUint16(1, Number(big));
    return o;
  }
  if (big < 0x100000000n) {
    const o = new Uint8Array(5);
    o[0] = t | 26;
    new DataView(o.buffer).setUint32(1, Number(big));
    return o;
  }
  const o = new Uint8Array(9);
  o[0] = t | 27;
  new DataView(o.buffer).setBigUint64(1, big);
  return o;
}
export const cUint = (v) => head(0, v);
export const cBytes = (b) => concat([head(2, b.length), b]);
export const cText = (s) => {
  const b = new TextEncoder().encode(s);
  return concat([head(3, b.length), b]);
};
export const cArray = (items) => concat([head(4, items.length), ...items]);
export function cMap(entries) {
  const sorted = [...entries].sort(([a], [b]) => {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  });
  return concat([head(5, sorted.length), ...sorted.flat()]);
}

function u64(v) {
  const o = new Uint8Array(8);
  new DataView(o.buffer).setBigUint64(0, BigInt(v));
  return o;
}

const LABEL = (s) => new TextEncoder().encode(s);
const CONTEXT_LABEL = LABEL("cryptography-suite/v4 context\u0000");
const RECIPIENTS_LABEL = LABEL("cryptography-suite/v4 recipients\u0000");
const RECORD_LABEL = LABEL("cryptography-suite/v4 record\u0000");

async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

/** Wrap like tests/fake_provider.py: AES-GCM(KEK, nonce, dek, SHA-256(binding)). */
export async function fakeWrap(kek, dek, protectedBytes) {
  const aad = new Uint8Array(await crypto.subtle.digest("SHA-256", protectedBytes));
  const key = await crypto.subtle.importKey("raw", kek, "AES-GCM", false, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, dek),
  );
  return concat([nonce, ct]);
}

/**
 * Build an envelope with full control over structure.
 *   keks: { "keyId/version": Uint8Array }
 *   recipients: [{ providerId, keyId, keyVersion, alg, metadata? }]
 *   extraHeader: [[encodedKey, encodedValue]]  (labels >= 10)
 */
export async function craft({
  keks,
  profile = 1,
  chunkSize = 16,
  plaintext = new Uint8Array(0),
  context = [],
  recipients,
  extraHeader = [],
  policyId = "cs-policy-v1:craft",
  dek = crypto.getRandomValues(new Uint8Array(32)),
  suite = 1,
}) {
  const messageId = crypto.getRandomValues(new Uint8Array(32));
  const s = await deriveKeySchedule(dek, messageId);
  const ctx = canonicalContext(context);
  const ctxCommit = await hmac(s.contextKey, concat([CONTEXT_LABEL, ctx]));
  const fields = [
    [cUint(1), cUint(suite)],
    [cUint(2), cBytes(messageId)],
    [cUint(3), cUint(chunkSize)],
    [cUint(4), cBytes(s.keyCommitment)],
    [cUint(5), cBytes(ctxCommit)],
    [cUint(6), cText(policyId)],
    [cUint(7), cArray([])],
    ...extraHeader,
  ];
  if (profile === 1) fields.push([cUint(9), cUint(plaintext.length)]);
  const header = cMap(fields);
  const pre = new Uint8Array(16);
  pre.set([0x89, 0x43, 0x53, 0x45, 4, 0, profile, 0]);
  const dv = new DataView(pre.buffer);
  dv.setUint32(8, header.length);
  const protectedBytes = concat([pre.subarray(0, 12), header]);
  const digest = await headerDigest(protectedBytes);
  const entries = [];
  for (const r of recipients) {
    const kek = keks[`${r.keyId}/${r.keyVersion}`] ?? crypto.getRandomValues(new Uint8Array(32));
    const wrapped = r.wrappedKey ?? (await fakeWrap(kek, dek, protectedBytes));
    const f = [
      [cUint(1), cText(r.providerId ?? "test.interop")],
      [cUint(2), cText(r.keyId)],
      [cUint(3), cText(r.keyVersion)],
      [cUint(4), cText(r.alg ?? "test-aes256gcm-binding-sha256")],
      [cUint(5), cBytes(wrapped)],
    ];
    entries.push(cMap(f));
  }
  const list = cArray(entries);
  const mac = await hmac(s.recipientsKey, concat([RECIPIENTS_LABEL, digest, list]));
  const section = cMap([
    [cUint(1), list],
    [cUint(2), cBytes(mac)],
  ]);
  dv.setUint32(12, section.length);
  const aes = await crypto.subtle.importKey("raw", s.contentKey, "AES-GCM", false, ["encrypt"]);
  const count = Math.max(1, Math.ceil(plaintext.length / chunkSize));
  const total = 16 + header.length + section.length + count * 21 + plaintext.length;
  const out = new Uint8Array(total);
  out.set(pre, 0);
  out.set(header, 16);
  out.set(section, 16 + header.length);
  let pos = 16 + header.length + section.length;
  for (let i = 0; i < count; i++) {
    const final = i === count - 1;
    const chunk = plaintext.subarray(i * chunkSize, (i + 1) * chunkSize);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: concat([new Uint8Array(4), u64(i)]),
          additionalData: concat([RECORD_LABEL, digest, u64(i), Uint8Array.of(final ? 1 : 0)]),
        },
        aes,
        chunk,
      ),
    );
    out[pos] = final ? 1 : 0;
    new DataView(out.buffer).setUint32(pos + 1, ct.length);
    out.set(ct, pos + 5);
    pos += 5 + ct.length;
  }
  return { envelope: out, dek, protectedBytes };
}
