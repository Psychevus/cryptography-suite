# Cryptography Suite

[![Python Version](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Build Status](https://github.com/Psychevus/cryptography-suite/actions/workflows/quality-gate.yml/badge.svg)](https://github.com/Psychevus/cryptography-suite/actions/workflows/quality-gate.yml)

**Policy-driven envelope encryption for Python.** One small API seals
application data under a fresh data key, wraps that key with the key provider
you choose (a KMS, an HSM, Vault), binds the result to your application
context, and opens it again only when every byte and every binding verifies.

> **Status: 4.0.0.dev0 pre-release.** The v4 core is implemented and tested,
> but it is not independently audited, the envelope format is proposed and not
> yet frozen, and no provider package has been released. Do not use it to
> protect production data yet. Version 3.0.0 on PyPI is the retired v3
> educational toolkit and is unrelated to this API.

## What it does

| Capability | How |
| --- | --- |
| Authenticated encryption | AES-256-GCM with a fresh 256-bit data key and message id per envelope; callers never handle nonces, keys, or algorithms |
| Key commitment | An HKDF-SHA-512 commitment binds every recipient to one data key, so no envelope can decrypt differently for different recipients ("invisible salamanders") |
| Context binding | Application context (`tenant`, `purpose`, ...) is authenticated through a data-key-keyed commitment; it is never stored, and holders of the envelope cannot guess it offline |
| Provider wrapping | Data keys are wrapped by an explicitly constructed `KeyProvider`, bound to the envelope's protected header; providers never see plaintext or context |
| Streaming | STREAM-style records bind index and final flag, so reordering, truncation, and appended data fail; plaintext is written only to a transactional sink that commits after the last record verifies |
| Rewrap / rotation | Move an envelope to a new key version without touching or re-encrypting its ciphertext |
| Policy | An immutable `Policy` with a content-derived id caps every size and count, restricts providers, requires context keys, and only ever narrows when composed |
| Verified | 100% line and branch coverage (combined Linux, macOS, Windows), published test vectors with an independent reader, Hypothesis property and mutation tests |
| Safe failure | Every failure is a typed, redacted error with a stable code; authentication and context failures share one message so they are not an oracle |
| Audit | Optional allowlisted `cs-audit/1` events with hashed identifiers and no secrets |

The byte-level format is specified in
[docs/v4/spec/envelope-format.md](docs/v4/spec/envelope-format.md), with
reproducible [test vectors](docs/v4/spec/vectors/envelope-v4.0.json) that the
test suite also checks with an independent reader written only from the
specification.

## Quick start

```python
from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector

provider = MyKmsProvider(...)          # any object implementing KeyProvider
policy = Policy.enterprise(approved_providers=[provider.provider_id])
protector = Protector(
    provider=provider,
    policy=policy,
    primary_key=KeyRef(provider.provider_id, "orders-data-key"),
    audit_sink=my_audit_sink,          # required by the enterprise policy
)

context = EncryptionContext({"tenant": "acme"}, purpose="invoice-archive")
envelope = protector.seal(b"confidential bytes", context=context)

assert protector.open(envelope, context=context) == b"confidential bytes"
print(protector.inspect(envelope))     # redacted metadata, no provider call

new_version = KeyRef(provider.provider_id, "orders-data-key", "2")
rotated = protector.rewrap(envelope, destination_key=new_version)
```

Streams use the same envelope family and write through a
`TransactionalSink`. `file_sink` stages output under an owned temporary name
and publishes it atomically only after the last record verifies; a failure
leaves no file, an existing file is replaced only if both the policy and the
caller allow it, and output can never be the open input:

```python
from cryptography_suite.streaming import file_sink

with open("/data/ledger.csv", "rb") as source:
    protector.seal_stream(
        source,
        file_sink(
            output_root="/data",
            relative_destination="ledger.csv.cse",
            policy=policy,
            source=source,
        ),
        context=context,
    )
```

### Providers

A provider implements four methods (`wrap_data_key`, `unwrap_data_key`,
`describe_key`, `health_check`) from
[`cryptography_suite.providers.KeyProvider`](src/cryptography_suite/providers/base.py).
It must bind wrapped keys to the `binding` bytes it is given, for example as a
KMS encryption context. Providers are separate, explicitly installed packages;
the core never discovers or selects one for you. Reference provider packages
for cloud KMS and Vault are planned (see the roadmap below).

## Roadmap

| Area | State |
| --- | --- |
| Envelope format, suite 1, vectors | Implemented; awaiting independent cryptographic review and freeze |
| `Protector` seal/open/inspect/rewrap and streams | Implemented |
| Policy model (RFC-0007) | Implemented except legacy-migration profiles |
| Transactional filesystem sink (`streaming.file_sink`) | Implemented and tested on Linux, Windows, and macOS |
| Provider packages (AWS, Google Cloud, Azure Key Vault, HashiCorp Vault) | Planned as separate distributions, with a shared conformance kit |
| Key lifecycle service (rotation, CAS, reconciliation) | Models only |
| `cryptosuite` CLI (RFC-0009) | Planned |
| Legacy v3 format migration (RFC-0008) | Planned |
| Second-language decoder and independent audit | Release gates for 4.0.0 |

The design is recorded in [ten RFCs](docs/v4/rfcs/) and the
[architecture documents](docs/v4/architecture/); phase evidence lives under
[docs/v4/](docs/v4/).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
The project makes no claim of independent audit, formal verification, FIPS
validation, or constant-time behavior beyond what pyca/cryptography provides
and the specification states.

## Development

Python 3.11 or newer is required.

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m mypy src/cryptography_suite
python -m ruff check src/cryptography_suite tests
python -m ruff format --check src/cryptography_suite tests
python tools/generate_envelope_vectors.py --check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## Historical v3 code

The v3 toolkit (primitives, PQC/FHE/ZK demos, pipelines, the
`cryptography-suite` CLI) is available only from the 3.0.0 release and Git
history. It is not a compatibility layer for v4.
