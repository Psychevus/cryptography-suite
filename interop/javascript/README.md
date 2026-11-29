# Envelopes in JavaScript

An independent reader and sealer for cryptography-suite envelope format v4.0, written
from [the specification](../../docs/v4/spec/envelope-format.md) alone, with
no dependencies. Every primitive comes from WebCrypto, so the same module
runs in Node.js 20+, Deno, Bun, Cloudflare Workers, and browsers.
Pre-release; not independently audited.

It exists for two reasons:

- **Interoperability.** A browser, an edge function, or a Node.js service can
  open envelopes that Python services seal, with the same verification:
  key commitment, recipient-manifest MAC, context commitment, and every
  record's STREAM binding, before any plaintext is returned.
- **Specification evidence.** A second implementation is a release gate
  (RFC-0010). The repository checks that this reader opens every published
  vector with every intermediate value, rejects every negative vector with
  the listed error code, and returns the same plaintext or the same error
  code as the Python implementation for thousands of random, tampered,
  truncated, and extended envelopes
  (`tests/contract/test_javascript_interop.py`).

```js
import { openEnvelope, inspectEnvelope } from "./src/envelope-reader.mjs";

const plaintext = await openEnvelope(envelopeBytes, {
  context: { tenant: "acme", purpose: "invoice-archive" },
  // Return the 32-byte data key for recipients you can unwrap (with your key
  // service SDK or an HPKE library), undefined to skip one, or throw.
  unwrap: async (recipient, protectedBytes) => {
    if (recipient.providerId !== "com.example.kms") return undefined;
    return myKeyService.unwrap(recipient.wrappedKey, protectedBytes);
  },
});
```

`sealEnvelope` (in `src/envelope-sealer.mjs`) writes one-shot envelopes that
Python services open:

```js
import { sealEnvelope } from "./src/envelope-sealer.mjs";

const envelope = await sealEnvelope(fileBytes, {
  context: { tenant: "acme", purpose: "browser-upload" },
  policyId: "cs-policy-v1:uploads",
  // Each recipient wraps the data key and binds it to protectedBytes.
  recipients: [async (dek, protectedBytes) => myKeyService.wrap(dek, protectedBytes)],
});
```

Neither module unwraps or wraps data keys itself; range reads and rewrap
stay in Python. `inspectEnvelope` returns unauthenticated metadata without
any key.

```console
npm test   # node --test test/
```
