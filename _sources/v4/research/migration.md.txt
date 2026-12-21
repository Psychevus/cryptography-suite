# Verify a change of data key

An archive owner wants a hybrid primary and an offline recovery recipient.
Replacing just the primary might leave an old escrow route. Even replacing
the only wrap can preserve a data key that once travelled under classical
protection. Run this experiment on **synthetic data only**. It lives in
the source tree and adds no SDK methods, wire fields or installed commands.

![Measured recovery outcomes from the experiment](migration.svg)

## Run from the checkout containing these tools

Use CPython 3.13 in a fresh virtual environment. Install the minimal locked
runtime and build tools, then the local package. The commands below use the
interpreter of the active environment.

```console
python -m pip install --require-hashes --only-binary :all: -r requirements-build.txt -r fuzz/requirements.txt
python -m pip install --no-deps --no-build-isolation -e .
python -m tools.pq_migration
python -m tools.pq_benchmark
```

For the regression suite, follow the developer setup in
[CONTRIBUTING](https://github.com/Psychevus/cryptography-suite/blob/main/CONTRIBUTING.md)
and run `python -m pytest -q tests/integration/test_pq_migration.py`.
A backend without ML-KEM or ML-DSA cannot run the complete experiment.
There is no classical fallback in the tool. A skipped backend test is missing evidence.

The demonstration checks two controls, then migrates 65,536 zero bytes.
The generated cryptographic keys are random. Successful output reads

```text
Mixed recipients   | Classical escrow opens the same data key
Rewrap             | Hybrid recipient, original data key
Full re-encryption | Distinct data key, both hybrid paths verified
Signed receipt     | Ed25519 + ML-DSA-65 verified (3373 bytes)
Historical copies  | Exposure unchanged
```

## What is actually checked

1. At synthetic ingestion `Identities.authorize` creates a trusted plan with
   an opaque job ID, SHA-256 of the precise source envelope, and three
   immutable HPKE references. Recomputing this plan from untrusted storage
   during migration would destroy the origin and replay check. The real
   controller would need an authenticated, versioned catalog.
2. Before any unwrap, `_preflight` checks the source digest, concrete hybrid
   key classes, roles and fingerprints. The target profile fixes a local HPKE
   provider, exactly two roles in order, and two allowed wrapping algorithms.
   The primary is ML-KEM-768 plus X25519. Recovery is ML-KEM-1024 plus P-384.
   This choice exercises both implementations. It does not imply a
   two-person quorum or independent custody.
3. An old-key-only reader authenticates every source byte with the expected
   context. A separate public-key-only writer calls `seal` to create a fresh
   DEK and message ID. No key or plaintext is written to disk by the tool.
4. `verify_migration` rejects a different manifest or policy ID. Inspection
   is a structural check only. Against those same immutable bytes the verifier
   fully reopens the source, then fully reopens the target twice with one
   private identity per reader. An unexpected extra, wrong version or
   inaccessible recovery key cannot pass by falling back to the primary.
5. The verifier compares recovered plaintext bytes directly. Its trusted local
   HPKE adapter compares ephemeral HMAC-SHA-256 observations of unwrapped DEKs
   under one fresh random challenge per check. Both destination observations
   must agree and differ from the source. Neither the comparison tags nor the
   challenge are exported. This is a local equality check. It cannot prove
   entropy quality, global uniqueness, erasure or separation of real operators.
6. Only a successful verifier can reach signing in this tool. The experiment
   signs a domain-prefixed statement with the existing hybrid signing class,
   then verifies both signatures. The statement covers job, source and target
   ciphertext digests, reader, ordered recipient versions, policy ID and result.
   It contains no plaintext hash or context. Key references and ciphertext
   digests can still link records. Limit who receives them.

## Check the retained sample without the SDK

The [synthetic evidence file](https://github.com/Psychevus/cryptography-suite/blob/main/docs/v4/research/synthetic-evidence.json)
uses a separate 256-byte run to keep the bundle small. From the repository
root, the following verifier needs only Python and pyca/cryptography with
ML-DSA support. It imports no project code.

```console
python tools/verify_pq_evidence.py docs/v4/research/synthetic-evidence.json --signer-sha256 ce88c54585543f68133f2201e991a4c3a6b8cfcd4d2c0217e6b86fa87224cdd2 --job 82006eb26e6b6f9904023a4ae4bf2579
```

It verifies the public-key fingerprint, signature domain, Ed25519 signature,
ML-DSA-65 signature, job ID, fixed policy ID, assertion type and both ciphertext digests.
It cannot verify plaintext equality without the private keys. The demonstration
pins are in the same repository as the sample. In a deployment, retain the
approved job, plan and signer fingerprint in a separate trusted channel.
Use `verify_receipt` with that exact plan to check the expected policy and
recipient identities. Prevent replay by recording the accepted job and
generation in a durable ledger. A valid signature alone cannot establish
that the signer ran the verifier.

`python -m tools.pq_migration --evidence` prints a new bundle with ephemeral
identities. The checked-in pins deliberately reject it. The interoperability
test exercises freshly generated evidence and negative cases. Do not retain
a real subject's ciphertext in a public receipt. This lab format is private
to the tools. It has no SDK compatibility commitment.

## Measurements

One Windows x64 CPython 3.13.2 run on 12 December 2026 used cryptography
51.0.1 with OpenSSL 4.1.1. Medians in milliseconds over 21 measured calls
after one warm-up per cell. Input setup, key generation, file I/O and network
services are excluded. Other jobs on the machine can affect the timings.

| Payload bytes | Source bytes | Target bytes | Rewrap | Migrate and sign | Private recheck | Public receipt check |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 481 | 3,470 | 0.831 | 10.160 | 4.364 | 0.291 |
| 65,536 | 66,021 | 69,010 | 0.753 | 10.276 | 4.845 | 0.798 |
| 1,048,576 | 1,049,376 | 1,052,365 | 3.641 | 53.310 | 13.898 | 2.590 |
| 8,388,608 | 8,391,760 | 8,394,749 | 7.684 | 181.607 | 82.275 | 19.194 |

The two hybrid wraps added 2,989 bytes over this specific single-recipient
source. The detached signature adds 3,373 bytes separately. The rewrap
control produces **one** hybrid recipient and preserves the DEK. Migration
includes private readback, both hybrid paths, signing and signature verification.
Private recheck and receipt columns time separate repetitions. Do not add them
to the migration column. Hashing the target makes the public check scale with
ciphertext length. These measurements do not size a cloud deployment.

## Before any real archive

This is bounded one-shot code. The policy defaults to 16 MiB. The process
holds all experiment identities and multiple plaintext copies. It offers no
durable staging, transactional catalog, external identity assurance, secure
erasure, live KMS evidence or crash-safe resume. Evaluate the
[threat model](quantum.md), [platform design](platform.md) and
[release conditions](../release-readiness.md) before extending it.
