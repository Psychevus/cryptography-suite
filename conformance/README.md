# Envelope conformance suite

A language-neutral test suite for implementations of the cryptography-suite
envelope format v4.0 ([specification](../docs/v4/spec/envelope-format.md),
[RFC-0029](../docs/v4/rfcs/RFC-0029-conformance-suite.md)). It complements
the [test vectors](../docs/v4/spec/vectors/envelope-v4.0.json), which give
every intermediate value for a few envelopes, with many envelopes and the
outcome each must produce.

## The corpus

[`envelope-v4.0-corpus.json`](envelope-v4.0-corpus.json) holds 248 cases:
valid envelopes of both profiles with one to three recipients, record sizes
from 1 to 256 bytes, and contexts that need Unicode NFC normalization; for
each, two random bit flips, a truncation, an extension, and a wrong context;
and targeted preamble mutations. Every case lists the expected outcome:

```json
{"id": "c0001", "description": "...", "envelope_hex": "...",
 "context": [["tenant", {"text": "acme"}], ["shard", {"bytes": "00ff"}]],
 "expected": {"ok": true, "plaintext_hex": "..."}}
```

or `"expected": {"ok": false, "code": "AUTHENTICATION_FAILED"}` with a
specification section 10 code.

The envelopes are sealed for a test provider any implementation can write
in a few lines: provider `test.interop`, wrapping algorithm
`test-aes256gcm-binding-sha256`, wrapped key `nonce (12 bytes) ||
AES-256-GCM(KEK, nonce, data key)` with additional data
`SHA-256(protected bytes)`, and the KEK for each `key_id/key_version` in the
corpus's `keks`. Recipients of other providers are skipped; an unknown
wrapping algorithm is `CAPABILITY_UNSUPPORTED` and an unknown key is
`KEY_NOT_FOUND`, as for any provider.

## Running an implementation

An adapter is any command that takes the corpus path as its last argument
and prints a JSON array with one outcome per case, in order. Then:

```console
python tools/conformance.py run -- <adapter command>
```

reports how many cases agree and lists the first disagreements, and exits
non-zero on any. Two adapters ship with the repository:

```console
python tools/conformance.py check      # the Python reference implementation
python tools/conformance.py run -- node interop/javascript/test/differential-runner.mjs
```

Both agree on all 248 cases.

## Regenerating

The corpus is byte-for-byte reproducible: every choice, data key, message
identifier, and nonce comes from SHAKE-256 over a fixed seed.
`python tools/conformance.py generate --check` fails if it is stale, and
`generate --force` rewrites it. Expected outcomes come from the reference
implementation, which is itself checked against the specification's
vectors and an independent decoder.
