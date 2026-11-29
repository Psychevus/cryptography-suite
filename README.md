# Cryptography Suite

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Build Status](https://github.com/Psychevus/cryptography-suite/actions/workflows/quality-gate.yml/badge.svg)](https://github.com/Psychevus/cryptography-suite/actions/workflows/quality-gate.yml)

**Policy-driven envelope encryption for Python.** One small API seals
application data under a fresh data key, wraps that key for every recipient
you configure (a cloud KMS, an offline recovery key, an HSM), binds the result
to your application context, and opens it again only when every byte and
every binding verifies. Large objects stream in bounded memory, can be read
back by byte range, and can be moved to new keys without re-encrypting.

> **Status: 4.0.0.dev0 pre-release.** The v4 core is implemented and tested,
> but it is not independently audited, the envelope format is proposed and not
> yet frozen, and no package has been released. Do not use it to protect
> production data yet. Version 3.0.0 on PyPI is the retired v3 educational
> toolkit and is unrelated to this API.

## What it does

| Capability | How |
| --- | --- |
| Authenticated encryption | AES-256-GCM under a fresh 256-bit data key and message id per envelope; callers never handle nonces, keys, or algorithms |
| Key commitment | An HKDF-SHA-512 commitment binds every recipient to one data key, so an envelope cannot decrypt differently for different recipients ("invisible salamanders") |
| Context binding | Application context (`tenant`, `purpose`, ...) is authenticated through a data-key-keyed commitment; it is never stored, and envelope holders cannot guess it offline |
| Multiple recipients | One envelope can carry a primary key and additional keys, such as a second region or an offline escrow key; any one of them opens it, and rotation never drops the others |
| Key-service cost at scale | Hierarchical branch keys with a bounded cache: one KMS call serves thousands of envelopes, with expiry, use limits, LRU eviction, and single-flight fetches |
| Public-key recipients | Built-in HPKE (RFC 9180, X25519 or P-384): services that only seal hold a public key and cannot decrypt what they write |
| Post-quantum recipients | Hybrid ML-KEM-768 + X25519 (X-Wing) and ML-KEM-1024 + P-384 HPKE recipients: the data key stays confidential while either half holds, against "harvest now, decrypt later" |
| Quorum recovery | A k-of-n recipient splits the data key with Shamir secret sharing among custodians (classical or post-quantum): no single person can recover anything (split knowledge and dual control) |
| Key services | Separate distributions for AWS Key Management Service, Google Cloud KMS, Azure Key Vault / Managed HSM, and HashiCorp Vault Transit; you construct the client, they never read credentials |
| Streaming | STREAM records bind index and final flag, so reordering, truncation, and appended data fail; plaintext is committed to a file only after the last record verifies |
| Range reads | `open_range` decrypts any byte range by reading only the records that cover it, so a 1 MiB read of a 50 GiB object reads about 1 MiB |
| Rewrap at any size | Move envelopes to a new key, or rotate key versions, by rewriting only the recipient section; `rewrap_stream` does it in bounded memory |
| Observability | `cryptography-suite-opentelemetry` exports operation counts, failure causes, and latency histograms, and adds span events to the current trace; nothing secret and no high-cardinality identifiers reach metrics |
| Tamper-evident audit | Optional `cs-audit/1` events, written as a hash chain signed with Ed25519 or with Ed25519 and ML-DSA-65 together, so the trail stays unforgeable after quantum computers; auditors need only the public key |
| Policy | An immutable `Policy` with a content-derived id caps every size and count, restricts providers and wrapping algorithms, requires context keys, and only ever narrows when composed |
| FIPS mode | `Policy.fips()` admits only FIPS-approved recipients (P-384, ML-KEM, RSA-OAEP, cloud KMS symmetric keys) and refuses to run unless pyca/cryptography is in FIPS mode |
| Command line | `cryptosuite encrypt / decrypt / inspect / rewrap / ...` with stable exit codes, JSON status, and atomic output |
| Beyond Python | A dependency-free JavaScript implementation on WebCrypto seals and opens envelopes in browsers, Node.js, Deno, and edge runtimes, interoperating with Python in both directions |
| Verified | 100% line and branch coverage (combined Linux, macOS, Windows); exhaustive bit-flip and truncation tests against every reader; Project Wycheproof against every primitive in use; a stateful keyring model; fuzzed input boundaries; published test vectors with an independent reader; an executable provider conformance kit |
| Safe failure | Every failure is a typed, redacted error with a stable code; authentication and context failures share one message so they are not an oracle |

Any implementation, in any language, can measure itself against the
[conformance suite](conformance/README.md): 248 envelopes with the
outcome each must produce, and a one-command runner. The Python and
JavaScript implementations agree on every case.

The byte-level format is specified in
[docs/v4/spec/envelope-format.md](docs/v4/spec/envelope-format.md), with
reproducible [test vectors](docs/v4/spec/vectors/envelope-v4.0.json) that the
test suite also checks with an independent reader written only from the
specification.

## Quick start

This runs as is, with no external service:

```python
from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

identity = generate_private_key()  # X25519; in practice, keep it offline
provider = HpkeRecipientProvider()
key = provider.add_identity("archive", identity)

protector = Protector(provider=provider, policy=Policy(), primary_key=key)
context = EncryptionContext({"tenant": "acme"}, purpose="invoice-archive")

envelope = protector.seal(b"confidential bytes", context=context)
assert protector.open(envelope, context=context) == b"confidential bytes"
print(protector.inspect(envelope))  # redacted metadata, no key needed
```

A service that only seals registers the public key instead
(`provider.add_recipient("archive", identity.public_key())`) and can then
seal but never open.

[`examples/`](examples/README.md) has runnable programs for rotation and
escrow, streaming and range reads, quorum recovery, per-tenant keys, the
audit trail, and COSE-HPKE; CI runs every one of them.

## Post-quantum recipients

Ciphertext recorded today can be decrypted by a future quantum computer if
its data key was wrapped only with classical cryptography. A hybrid recipient
wraps it under ML-KEM (FIPS 203) and a classical key together, so it stays
confidential while either one holds:

```python
from cryptography_suite.providers.hpke import (
    HpkeKem,
    generate_private_key,
    post_quantum_available,
    private_key_pem,
)

assert post_quantum_available()  # needs a backend with ML-KEM
identity = generate_private_key(HpkeKem.MLKEM768_X25519)
key = provider.add_identity("archive-pq", identity)
pem_bundle = private_key_pem(identity, password=b"...")  # two PKCS #8 keys
```

Add the hybrid key as an additional recipient next to an existing primary
key, then `rewrap` older envelopes to it; nothing in the envelope format
changes. See [RFC-0017](docs/v4/rfcs/RFC-0017-post-quantum-hybrid-recipients.md).

The key service can hold the post-quantum key as well: Google Cloud KMS
`ML_KEM_768`, `ML_KEM_1024`, and `KEM_XWING` keys work as primary keys
through `cryptography-suite-gcp-kms`, which writes standard RFC 9180 HPKE
ciphertexts whose private key never leaves Cloud KMS
([RFC-0022](docs/v4/rfcs/RFC-0022-cloud-kms-post-quantum-kem.md)).

## Quorum recovery: no single person holds the keys

```python
from cryptography_suite.providers.quorum import QuorumRecipientProvider

board = QuorumRecipientProvider()
recovery = board.add_quorum(
    "board-recovery",
    [cfo_public_key, ciso_public_key, general_counsel_public_key],
    threshold=2,
)
```

Added as an additional recipient, the quorum key lets any two of the three
custodians recover an envelope together, and no one alone. Custodian keys
can be post-quantum hybrids, and each share is bound to its envelope,
quorum version, and position. Recovery can be a distributed ceremony in
which no private key moves: each custodian runs `release_share` on their
own machine and returns only their share, encrypted to the coordinator's
ephemeral key. See [RFC-0021](docs/v4/rfcs/RFC-0021-quorum-recipients.md)
and [RFC-0025](docs/v4/rfcs/RFC-0025-distributed-quorum-recovery.md).

## One KMS call for thousands of envelopes

```python
from cryptography_suite.providers.hierarchical import (
    HierarchicalKeyProvider,
    InMemoryBranchKeyStore,  # or your database-backed BranchKeyStore
)

branches = HierarchicalKeyProvider(
    store=InMemoryBranchKeyStore(),
    root=kms,
    root_key=KeyRef(AWS, "alias/payments"),
    cache_ttl=300,
    max_uses=100_000,
)
tenant_key = branches.create_branch_key("tenant-acme")  # one KMS call
```

Each envelope's data key is then wrapped locally under a key derived from
the cached branch key; the KMS sees one unwrap per branch key per cache
lifetime ([RFC-0026](docs/v4/rfcs/RFC-0026-hierarchical-keys.md)).

## COSE-HPKE for devices, wallets, and firmware

```python
from cryptography_suite import cose

message = cose.encrypt(
    reading,
    [cose.Recipient(device_public_key, cose.HpkeAlgorithm.HPKE_1_KE, kid=b"meter-17")],
)
reading = cose.decrypt(message, device_private_key, kid=b"meter-17")
```

`cryptography_suite.cose` reads and writes HPKE-encrypted COSE
(draft-ietf-cose-hpke), the format of constrained devices, EU digital
identity wallets, mobile driver's licences, and SUIT firmware updates. It
covers all sixteen ciphersuites in both modes, base and pre-shared-key, and
COSE_Key encoding. The keys are the same pyca/cryptography keys the v4 HPKE
recipients use. It is checked against the draft's own examples, the RFC 9180
test vectors, and pyca/cryptography's HPKE
([RFC-0030](docs/v4/rfcs/RFC-0030-cose-hpke.md)).

## A production shape: KMS primary, offline escrow

```python
from cryptography_suite import KeyRef, Policy, Protector
from cryptography_suite.providers.hpke import HpkeRecipientProvider
from cryptography_suite_aws_kms import PROVIDER_ID as AWS, AwsKmsProvider

kms = AwsKmsProvider(boto3_kms_client)              # you own the client
escrow = HpkeRecipientProvider()
escrow.add_recipient("break-glass", recovery_public_key)

protector = Protector(
    providers=[kms, escrow],
    policy=Policy.enterprise(approved_providers=[AWS, escrow.provider_id]),
    primary_key=KeyRef(AWS, "alias/payments"),
    additional_keys=[KeyRef(escrow.provider_id, "break-glass")],
    audit_sink=audit_chain,
)
```

Every envelope is wrapped for both keys, bound to the same header. If the
KMS key is disabled or a region is lost, the recovery identity opens
everything; when the KMS key rotates, `rewrap` replaces only the KMS
recipient and keeps the escrow one.

Opening uses only the keys a `Protector` is configured with, plus any
`decryption_keys` you list (such as a key retired from sealing). A recipient
that names any other key is never sent to a key service, even one your
credentials could use, so an envelope someone made under their own key is
not accepted as yours ([RFC-0031](docs/v4/rfcs/RFC-0031-security-audit.md)).

## Streams, ranges, and rewrap at scale

```python
from cryptography_suite.streaming import file_sink

with open("/data/ledger.csv", "rb") as source:
    protector.seal_stream(
        source,
        file_sink(output_root="/data", relative_destination="ledger.cse",
                  policy=policy, source=source),
        context=context,
    )

with open("/data/ledger.cse", "rb") as sealed:
    page = protector.open_range(sealed, offset=4_000_000, length=65_536,
                                context=context)
```

`file_sink` stages output under an owned temporary name and publishes it
atomically only after the last record verifies; a failure leaves no file, and
output can never overwrite the open input. `open_range` accepts any seekable
file object, including object-store file objects that issue ranged reads, and
authenticates every byte it returns together with its position.
`rewrap_stream` moves an archive to a new key while copying its records
unchanged.

## Tamper-evident audit

```python
from cryptography_suite.audit.chain import AuditChain, verify_audit_chain

chain = AuditChain(append_only_writer, signing_key, chain_id="prod.payments")
protector = Protector(..., audit_sink=chain)
...
verify_audit_chain(lines, signing_key.public_key(), chain_id="prod.payments",
                   expected_end=published_checkpoint)
```

Each event becomes a canonical JSON record with a sequence number, the
previous record's hash, and an Ed25519 signature; with
`HybridSigningKey.generate()` each record is also signed with ML-DSA-65
(FIPS 204) and verifies only when both signatures do
([RFC-0020](docs/v4/rfcs/RFC-0020-post-quantum-audit-chain.md)). Any edit, insertion,
deletion, or reordering is reported with its line number; publishing
`chain.checkpoint()` somewhere the writer cannot change also exposes
truncation.

## Command line

```console
$ cryptosuite --provider-config keys.json encrypt \
      --input report.pdf --output report.pdf.cse --context-file context.json
$ cryptosuite --output json inspect --input report.pdf.cse
$ cryptosuite --provider-config keys.json decrypt --input report.pdf.cse \
      --output report.pdf --context-file context.json --secret-fd 3 3<identity.pem
```

The command tree, options, exit codes, and `cryptosuite-status/1` JSON are
specified in [RFC-0009](docs/v4/rfcs/RFC-0009-cli-contract.md) and
[RFC-0015](docs/v4/rfcs/RFC-0015-cli-implementation.md). Secrets never travel
in arguments or environment variables, output is always written atomically,
and status never contains paths, context values, or keys.

## Providers

A provider implements four methods (`wrap_data_key`, `unwrap_data_key`,
`describe_key`, `health_check`) of
[`KeyProvider`](src/cryptography_suite/providers/base.py) and binds each
wrapped key to the envelope header it is given. Nothing is discovered or
selected implicitly.

| Provider | Package | Envelope records |
| --- | --- | --- |
| HPKE public-key recipients, classical and post-quantum hybrid | core (`cryptography_suite.providers.hpke`) | Public-key fingerprint |
| AWS Key Management Service | `cryptography-suite-aws-kms` | Key ARN |
| Google Cloud KMS, including post-quantum ML-KEM and X-Wing keys | `cryptography-suite-gcp-kms` | CryptoKeyVersion name |
| Azure Key Vault and Managed HSM (RSA keys) | `cryptography-suite-azure-keyvault` | Key name and version |
| HashiCorp Vault Transit (AEAD keys) | `cryptography-suite-hashicorp-vault` | Key name and version |

`cryptography_suite.providers.conformance.verify_provider(provider, key)` runs
the nine contract checks every provider must pass (binding enforced,
tampering rejected, randomized wrapping, immutable versions, and more), so
third-party providers can prove conformance against a real test key.

## Roadmap

| Area | State |
| --- | --- |
| Envelope format, suite 1, vectors | Implemented; awaiting independent cryptographic review and freeze |
| `Protector`: seal, open, inspect, range reads, rewrap, streams, keyrings | Implemented |
| HPKE recipients; AWS, Google Cloud, and Azure key service distributions; conformance kit | Implemented; cloud providers tested against in-memory service models (Azure also through the real SDK's local cryptography), live integration pending |
| Tamper-evident audit chain | Implemented |
| `cryptosuite` CLI | Implemented except legacy migration and machine progress |
| Policy model (RFC-0007) | Implemented except legacy-migration profiles |
| ML-KEM hybrid HPKE recipients | Implemented (RFC-0017) |
| HashiCorp Vault Transit provider | Implemented (RFC-0024); tested through the real hvac client over an in-process HTTP transport |
| COSE-HPKE interoperability | Implemented (RFC-0030) to draft-ietf-cose-hpke-27; identifiers follow the draft until IANA assigns them |
| Key lifecycle service (rotation, CAS, reconciliation) | Models only |
| Legacy v3 format migration (RFC-0008) | Planned |
| Second-language implementation | JavaScript reader and sealer on WebCrypto, verified against the vectors and differentially against Python in both directions (RFC-0023) |
| Independent audit | Release gate for 4.0.0 |

The design is recorded in the [RFCs](docs/v4/rfcs/) and the
[architecture documents](docs/v4/architecture/); phase evidence lives under
[docs/v4/](docs/v4/).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
The project makes no claim of independent audit, formal verification, FIPS
validation, or constant-time behavior beyond what pyca/cryptography provides
and the specification states.

## Development

Python 3.11 through 3.15 are tested.

```bash
python -m pip install -r requirements-dev.txt
python -m pip install -e . -e packages/cryptography-suite-aws-kms -e packages/cryptography-suite-gcp-kms -e packages/cryptography-suite-azure-keyvault -e packages/cryptography-suite-hashicorp-vault -e packages/cryptography-suite-opentelemetry
python -m pytest
python -m mypy src/cryptography_suite packages/cryptography-suite-aws-kms/src packages/cryptography-suite-gcp-kms/src packages/cryptography-suite-azure-keyvault/src packages/cryptography-suite-hashicorp-vault/src packages/cryptography-suite-opentelemetry/src tests tools
python -m ruff check src tests tools packages
python -m ruff format --check src tests tools packages
python tools/generate_envelope_vectors.py --check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## Historical v3 code

The v3 toolkit (primitives, demos, pipelines, the old `cryptography-suite`
command) is available only from the 3.0.0 release and Git history. It is not
a compatibility layer for v4.
