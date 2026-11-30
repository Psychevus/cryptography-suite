# Project Wycheproof vectors

These files are unmodified test vectors from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) (`testvectors_v1/`), at
the commit recorded in [`MANIFEST.json`](MANIFEST.json), stored
gzip-compressed. They are licensed under the Apache License, Version 2.0;
see the upstream repository for the license text and contributors.

`MANIFEST.json` lists the SHA-256 of each uncompressed file, which
`tests/unit/test_wycheproof.py` verifies before use. To move to another
commit:

```console
python tools/update_wycheproof.py --commit <40-character commit hash>
```

Only the primitives the SDK uses are pinned: AES-256-GCM, HKDF-SHA-256 and
HKDF-SHA-512, HMAC-SHA-256, X25519, ECDH on P-384, Ed25519, RSA-OAEP with
SHA-256, ML-KEM-768 and ML-KEM-1024, and ML-DSA-65.
