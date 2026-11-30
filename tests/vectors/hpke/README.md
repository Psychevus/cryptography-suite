# RFC 9180 HPKE vectors for the COSE-HPKE ciphersuites

`rfc9180-cose-suites.json` is a selection from the test vectors the CFRG
publishes for RFC 9180 in
[cfrg/draft-irtf-cfrg-hpke](https://github.com/cfrg/draft-irtf-cfrg-hpke)
(`test-vectors.json`), at the commit recorded in
[`MANIFEST.json`](MANIFEST.json), which also records the SHA-256 of the
upstream file. See the upstream repository for its licensing terms.

Only what single-shot COSE-HPKE exercises is kept: the base and PSK modes of
the (KEM, KDF, AEAD) triples registered by draft-ietf-cose-hpke section 4,
each case with its first encryption (sequence number zero). That is 14 cases;
the upstream file has no DHKEM(P-384) vectors, so HPKE-1 is checked instead
by differential tests against pyca/cryptography's HPKE
(`tests/unit/test_cose_hpke.py`).

To move to another commit:

```console
python tools/update_hpke_vectors.py --commit <40-character commit hash> --sha256 <expected SHA-256>
```
