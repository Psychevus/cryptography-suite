# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.0.0rc2] - 2026-12-12

This prerelease is under public review and is **not independently audited**.
Use synthetic data for evaluation. The format, API, CLI and JSON contracts
remain frozen from RC1. The [call for review](https://github.com/Psychevus/cryptography-suite/issues/226)
remains open.

### Added
- A source-tree inventory checks each declared recovery path against the
  operator's history assumptions. It can export a CycloneDX 1.6 cryptographic
  inventory. It cannot authenticate an envelope or approve retirement.
- An optional service exercise tests synthetic readback, tenant separation
  and data modification. SDK doubles keep the automated rehearsal local.
  External operators must verify actual service usage separately.
- A common six-wheel build for 15 hosted compatibility checks and the
  corresponding Windows 11 procedure. The first v4 release now checks
  the RFC-0036 gate table, review clock and frozen evidence before building.
  The stable tag job also checks previous main runs for that revision.
- A synthetic source-tree migration experiment compares mixed recovery,
  rewrap and fresh-key re-encryption. It checks both hybrid paths and
  signs an example with Ed25519 and ML-DSA-65. The sample has a separate
  verifier. The installed SDK and its public contracts are unchanged.

### Changed
- CI tests cryptography 51.0.1 and keeps the supported 50.0.0 minimum.
  The isolated wheel test and SBOM generation use pinned runtime inputs.
  Release checks compare SBOM versions and verify a separately recorded
  SBOM digest before attestation and GitHub upload.
- Coverage-guided fuzzing is requested for every pull request under
  RFC-0036. Scheduled batch runs retain their current budget. Both
  ClusterFuzzLite runner images are pinned by digest to avoid drift.
- Corrected the description of record AAD, the scope of audit checkpoints,
  the release status, and guidance for rebuilding on Windows. The record
  encoding and vectors are unchanged.
- `SECURITY.md`, the production checklist, the support reference, and the
  envelope specification's status line now say what the README says since
  4.0.0rc1: the format is frozen for 4.0, and 4.0.0 follows RFC-0036's
  `community-reviewed` path. They still said the format was not frozen until
  RC1.

## [4.0.0rc1] - 2026-12-01

The first release candidate. The envelope format, the public API, the
command line, and the JSON documents are frozen for 4.0
(`tests/contract/snapshots/public-surface.txt`), and the public review of
RFC-0036 starts: at least 60 days before 4.0.0, with the
[review guide](docs/v4/security/review-guide.md). A change to any frozen
part restarts it. The core and the five provider distributions move to
4.0.0rc1 together, each provider pinning the core exactly.

### Added
- Coverage-guided fuzzing with ClusterFuzzLite and atheris (RFC-0036
  gate 4): harnesses in `fuzz/` for the envelope readers, both CBOR
  decoders, the COSE-HPKE decoders, the JSON documents (policy, branch-key
  records, quorum messages, command-line configuration), audit-chain
  verification, the key readers, and the four v3 file readers. They run on
  every pull request that touches the code and nightly on `main`; the
  strict CBOR decoder is also checked to accept only what it would encode
  byte for byte.
- A risk register (`docs/v4/security/risk-register.md`, RFC-0036 gate 3)
  lists the eleven residual risks of RFC-0031 and RFC-0035, each with an
  owner, a rationale, a compensating control, and a review date. A test
  fails if a review's residual risk is missing from it, and the release
  workflow refuses to publish while an accepted risk is past its review
  date.
- `cryptography_suite_aws_kms.envelope_binding_context(envelope)` returns the
  encryption context that CloudTrail records for every KMS call made for an
  envelope, computed from the envelope or its first bytes. During an
  incident it finds the envelopes a suspicious call opened, as the first
  runbook describes; before, that needed the envelope's protected bytes,
  which no public function returned.
- The incident runbooks run as executable drills on every change
  (`tests/integration/test_runbooks.py`; record in
  `docs/v4/security/runbook-exercises.md`).

### Fixed
- A PKCS #8 private key whose raw X25519, Ed25519, X448, or Ed448 key has
  the wrong length made `load_private_key_pem` and the v3 key reader raise
  `cryptography.exceptions.InternalError`, which OpenSSL reports for such a
  key, instead of their documented `ValueError` and `EnvelopeError`
  (`FORMAT_INVALID`). A caller that handled the documented errors, such as
  a key import, failed with an unexpected exception instead. Found by the
  new coverage-guided fuzzer on its first run.

### Changed
- The post-quantum guide states that `rewrap` keeps the data key: a copy of
  an envelope captured before the rewrap stays protected only by its old
  classical recipient, so where earlier exposure is plausible the guide
  re-encrypts instead, with a runnable example.
- The runbooks, as their first exercise found: switching back after a
  key-service outage re-encrypts the envelopes written meanwhile, because
  a rewrap replaces a recipient and cannot restore the failed region's;
  storage damage shows as `FORMAT_INVALID` or `TRAILING_DATA`; and
  verifying an audit trail up to its last matching checkpoint is spelled
  out.
- RFC-0036 amends RFC-0010's path to 4.0.0: a public review period of at
  least 60 days, at least one external review, an external trial, an
  independent rebuild, and continuous fuzzing replace the funded audit,
  design-partner soak, and independent approver. 4.0.0 will state its
  assurance level as `community-reviewed`; the independent audit remains
  the separate `audited` level.

### Security
- The minimum pyca/cryptography version is 50.0.0. Earlier releases have
  known vulnerabilities: wheels before 48.0.1 bundle a vulnerable OpenSSL
  (GHSA-537c-gmf6-5ccf), and three issues in features this library does not
  use are fixed in 49.0.0 and 50.0.0 (PYSEC-2026-3552 to 3554). A floor that
  admits them let a resolver pick one.
- Every `pip install` in CI is pinned (RFC-0036 gate 7). The developer
  tooling (`requirements-dev.txt`) and the release checks
  (`requirements-release.txt`) are hashed locks of their whole dependency
  closure, generated by `tools/update_locks.py` for Linux, macOS, and
  Windows on CPython 3.11 to 3.15 and installed with `--require-hashes`.
  The package and its providers then install without dependencies or build
  isolation, on the locked build backend; the fuzzers' image builds the
  package's wheel from the hashed `requirements-build.txt`. Before, CI
  resolved transitive dependencies and build backends from PyPI at run
  time, unpinned. A test fails on any other form of install.

### Documentation
- A review guide (`docs/v4/security/review-guide.md`) for reviewing the
  code, rebuilding a release, and trying a provider.
- `SECURITY.md` lists the beta as the supported pre-release.

## [4.0.0b2] - 2026-12-01

### Added
- The five provider distributions (`cryptography-suite-aws-kms`,
  `-gcp-kms`, `-azure-keyvault`, `-hashicorp-vault`, and `-opentelemetry`)
  are published to PyPI, each pinned to the same core version.

### Changed
- The release workflow builds, checks, attests, and publishes the five
  provider distributions under `packages/` together with the core, at the
  same version. The reproducible-build comparison and the SBOM cover all
  six distributions.

## [4.0.0b1] - 2026-11-30

v4 is a deliberate rewrite into a small, policy-driven envelope-encryption
SDK. It is not source- or ciphertext-compatible with 3.x; see
`docs/v4/rfcs/RFC-0008-legacy-and-migration-policy.md` for the migration plan.

### Added
- Envelope format v4.0 with a normative specification
  (`docs/v4/spec/envelope-format.md`) and reproducible positive and negative
  test vectors checked against an independent reader.
- Suite 1 (`CS4-AES256GCM-HKDF-SHA512-COMMIT`): AES-256-GCM, HKDF-SHA-512 key
  schedule, key commitment, DEK-keyed context commitment, and an
  authenticated recipient manifest.
- `Protector.seal`, `open`, `inspect`, `rewrap`, `seal_stream`, and
  `open_stream`, with bounded retries for transient provider failures,
  cancellation, and secret-free audit events.
- Immutable `Policy` with a content-derived `policy_id`, built-in
  `enterprise()` and `development()` profiles, monotonic `restrict()`, and
  strict JSON round-tripping.
- `OperationalError` for I/O, existing-output, cancellation, and internal
  failures.
- A strict deterministic-CBOR codec for envelope headers.
- A failure-atomic filesystem sink and the public `streaming.file_sink`
  factory, which applies the policy's overwrite authority and resource bounds
  and refuses to write over the open input.
- Keyrings (RFC-0011): `Protector` takes several providers and seals one
  recipient per key, primary first, then `additional_keys` such as a second
  region or an offline escrow key. Open falls back across recipients,
  including when a primary version is disabled; rotation never drops an
  unrelated recipient.
- HPKE public-key recipients (RFC-0012):
  `providers.hpke.HpkeRecipientProvider` wraps data keys with RFC 9180 HPKE
  (X25519 or P-384), so sealers that hold only public keys cannot decrypt.
- Authenticated range reads (RFC-0013): `Protector.open_range` reads and
  authenticates only the records that cover a byte range; ranges past the end
  authenticate the final record.
- `protector.inspect_envelope` (no provider needed, streams in bounded
  memory) and `Protector.rewrap_stream` (rewraps archives of any size).
- Tamper-evident audit (RFC-0014): `audit.chain.AuditChain` writes
  Ed25519-signed, hash-chained records and `verify_audit_chain` reports any
  edit, insertion, deletion, reordering, or truncation against a checkpoint.
- The `cryptosuite` command (RFC-0009, RFC-0015) with the exact stable
  command tree, `cryptosuite-status/1` JSON, stable exit codes, secret
  channels, cooperative cancellation, and atomic output.
- `cryptography-suite-aws-kms` and `cryptography-suite-gcp-kms` provider
  distributions (RFC-0016) and the executable provider conformance kit
  `providers.conformance.verify_provider`.
- `streaming.filesystem_capabilities` reports the platform's atomic-output
  guarantees; `providers.SecretBytes` is public for provider authors.
- Post-quantum hybrid recipients (RFC-0017): `HpkeKem.MLKEM768_X25519`
  (X-Wing) and `HpkeKem.MLKEM1024_P384` wrap the data key under ML-KEM and a
  classical key together. `HybridPublicKey`, `HybridPrivateKey`,
  `post_quantum_available()`, and `private_key_pem()` cover key handling;
  hybrid identities load from a two-key PKCS #8 bundle, and backends without
  ML-KEM refuse hybrids instead of downgrading.
- Post-quantum audit trails (RFC-0020): `audit.chain.HybridSigningKey`
  signs every record with Ed25519 and ML-DSA-65 under schema
  `cs-audit-chain/2`; a record verifies only when both signatures do, and
  the verifier's key type prevents downgrading a hybrid trail.
- Quorum recipients (RFC-0021): `providers.quorum.QuorumRecipientProvider`
  splits the data key with Shamir secret sharing among 2 to 16 HPKE
  custodians (classical or post-quantum) so that recovery needs any
  `threshold` of them; shares are bound to the envelope, quorum version,
  and position.
- Post-quantum Cloud KMS keys (RFC-0022): the Google Cloud KMS provider
  wraps to `ML_KEM_768`, `ML_KEM_1024`, and `KEM_XWING` key-encapsulation
  keys as standard RFC 9180 HPKE ciphertexts (verified against
  pyca/cryptography's HPKE); only `Decapsulate` reaches Cloud KMS.
- JavaScript sealing (`interop/javascript/src/envelope-sealer.mjs`):
  one-shot envelopes sealed in a browser or Node.js open in Python, checked
  by a reverse differential test.
- An independent JavaScript reader (RFC-0023, `interop/javascript`):
  dependency-free, on WebCrypto, written from the specification; it opens
  every vector with every intermediate value, rejects every negative
  vector with its code, and agrees with Python on thousands of random and
  tampered envelopes in a differential test.
- COSE-HPKE (RFC-0030): `cryptography_suite.cose` encrypts and decrypts
  COSE_Encrypt0 (Integrated Encryption) and COSE_Encrypt (Key Encryption)
  messages per draft-ietf-cose-hpke-27, in all sixteen ciphersuites, in the
  base and pre-shared-key modes, and encodes and checks COSE_Key. HPKE
  (RFC 9180) is assembled from pyca/cryptography primitives, because its
  own HPKE has no additional data or PSK mode. It is pinned to the CFRG test
  vectors and checked against pyca/cryptography's HPKE in both directions.
  The draft's examples decrypt; section 5.2's 128-bit AES-GCM IV conflicts
  with RFC 9053's 96-bit nonce and is rejected, while its HPKE recipient is
  reproduced exactly.
- Project Wycheproof (2,827 cases at a pinned C2SP commit, checksummed)
  runs against every primitive the SDK uses, called exactly as the SDK
  calls it: AES-256-GCM, HKDF-SHA-256/512, HMAC-SHA-256, X25519, ECDH
  P-384, Ed25519, RSA-OAEP-SHA-256, ML-KEM-768/1024, and ML-DSA-65.
- Conformance suite (RFC-0029): `conformance/` publishes a reproducible
  248-case corpus with expected outcomes and a test provider anyone can
  implement; `tools/conformance.py` runs any adapter command against it.
  The Python and JavaScript implementations agree on every case.
- OpenTelemetry (RFC-0028): `cryptography-suite-opentelemetry` records
  operations, failures by error type, and durations as metrics, and span
  events on the current span; `audit.fanout.FanOutAuditSink` feeds it and
  the signed audit chain together without one failure costing the other.
- FIPS mode (RFC-0027): `Policy.fips()`, `approved_wrapping_algorithms`,
  and `require_fips_backend` restrict recipients to FIPS-approved
  algorithms on a FIPS-mode backend; earlier policy identifiers are
  unchanged. `cryptosuite doctor` reports `fips_backend`.
- Hierarchical keys (RFC-0026): `providers.hierarchical.HierarchicalKeyProvider`
  wraps data keys under cached branch keys, so one root key-service call
  serves thousands of envelopes; the cache is bounded by TTL, use count,
  and size, overwrites evicted material, and fetches each branch key once
  under concurrency.
- Distributed quorum recovery (RFC-0025): `RecoveryCeremony`,
  `ShareRequest`, and `release_share` let custodians release their shares
  from their own machines, re-encrypted to an ephemeral (post-quantum when
  available) coordinator key, so no custodian private key ever moves.
- `cryptography-suite-hashicorp-vault` (RFC-0024): Vault Transit AEAD keys
  wrap with the envelope header's digest as Transit `associated_data`, pin
  the exact key version, and report versions below
  `min_decryption_version` as disabled.
- `cryptography-suite-azure-keyvault` (RFC-0019): Azure Key Vault and
  Managed HSM RSA keys wrap with RSA-OAEP-256 and bind each wrap to the
  envelope header with an encrypted digest checked in constant time.
- Deep verification: every single-bit change and truncation of envelopes
  with classical and hybrid recipients is refused by `open`,
  `open_stream`, and `open_range`; `open_range` is checked against slicing
  for every offset and length on record-boundary grids; a Hypothesis
  state machine models seal, rotate, disable, rewrap, and range reads; a
  shared `Protector` and audit chain are stressed by concurrent threads
  during rotation; and every untrusted-input boundary, including the CLI,
  is fuzzed. The weekly deep run raises the budgets 25-fold.
- Blind adversarial review (RFC-0035): six context-free reviewers, each
  finding proved by a failing test; 36 findings fixed or recorded. High:
  hierarchical providers now use only branch keys their configured root key
  wrapped; quorum custodians release only to the coordinator fingerprint they
  were given (`release_share(..., coordinator=)`, schemas `/2`), and releases
  are authenticated by per-request tokens. Medium: the JavaScript reader
  requires `trustedKeys`; an escrow recipient keeps time and its place during
  a primary outage (deadline sharing, and rewrap replaces the primary,
  spec 8.4); streaming operations record their success event before
  publishing; Windows sinks pin parent directories; `--status-file` is
  published like any output; crafted RSA keys load in bounded time; releases
  build from hashed tools, verify digests, and require a commit of `main`.
  Low: limits, parsers, timeouts, and cleanup across the rest.
- Key-material migration (RFC-0034): `inventory_keystore` describes a v3
  `LocalKeyStore` without decrypting any key, quarantines what it cannot
  trust, and reports unencrypted keys, weak key-file encryption, and
  passwords stored beside their keys: 3.0.0 wrote them there in clear
  (finding K-1), so its keystore keys must be treated as unencrypted.
  `import_legacy_key` registers a v3 PEM or DER key with an HPKE provider
  under the policy, accepting only X25519 and P-384, an unencrypted private
  key only under `pem-der-unencrypted`, and nothing else; no key material is
  exported. `cryptosuite migrate` runs both, and `cs-key-inventory/1` and
  `cs-key-import-receipt/1` record them. The vectors were made by v3's own
  keystore and serializers.
- Legacy migration (RFC-0008, RFC-0033): `cryptography_suite.legacy` reads
  the v3 encrypted formats (`raw-aes` and `password-aes-v3` of the 3.0.0
  release, and the unreleased `csf-v2` and `csf-v1`), with every key
  derivation, and `cryptography_suite.migration.migrate_legacy` moves a file
  into a v4 envelope without writing plaintext: the legacy tag is checked at
  the end, a second reader reopens the new envelope through the public API,
  and only a matching result is published. A `cs-migration-receipt/1`
  records the migration. `Policy.migration` grants named formats until a
  deadline, and `cryptosuite migrate` runs it, as a dry run by default. The
  test vectors were made by the original v3 code.
- `rewrap` and `rewrap_stream` take `replace=`, and `cryptosuite rewrap` takes
  `--replace-key`, naming the recipient to replace (RFC-0032). Without it, a
  rewrap to a key with a new name replaces the recipient that unwrapped,
  normally the primary key: moving an escrow recipient to a new escrow key
  dropped the primary recipient and kept the old escrow one. A recipient the
  envelope does not hold is refused before any key is used, and a rerun is
  a no-op.
- `tools/benchmark.py` measures seal and open throughput, small-message
  latency, and hierarchical keys against direct key-service calls under a
  simulated latency; `docs/v4/benchmarks.md` records a reference run.
- `examples/`: runnable programs for rotation and escrow, streaming and
  range reads, quorum recovery, per-tenant keys, the audit trail, and
  COSE-HPKE. CI runs each one and holds them to the same lint and strict
  type checks as the package.
- Documentation: a user guide (installation, quick start, concepts, key
  services with the permissions each operation needs, rotation and
  recovery, streaming and range reads, post-quantum protection, quorum
  recovery, multi-tenant keys, audit and observability, policies, COSE-HPKE,
  the command line, JavaScript and conformance, custom providers, a
  production checklist, and migrating from v3) and an error reference.
  `tests/contract/test_documentation.py` runs every code block of the guides
  and the README and checks every link, so the documentation stays correct.
  The README is now a landing page whose links also work on PyPI, and the
  API reference covers every public module.
- Release readiness: `tools/api_snapshot.py` records the whole public
  surface (every public signature, enum value, and error code, the CLI's
  commands, options, and exit codes, and the format and schema
  identifiers) in `tests/contract/snapshots/public-surface.txt`, and the
  test suite fails on any unreviewed change, as RFC-0010 requires before
  the API freeze. `cryptosuite doctor` reports the envelope format, suites,
  and JSON schemas this build speaks. New pages: support and
  compatibility, incident runbooks, and a release readiness report that
  maps every RFC-0010 gate to its evidence. SUPPORT.md, CODE_OF_CONDUCT.md,
  and CITATION.cff complete the repository.

### Changed
- `cryptosuite --help` describes every option and lists the exit codes; the
  public classes and `Protector` methods have complete docstrings; the
  provider distributions carry full package metadata; the JavaScript
  package exports the sealer as well as the reader.
- Version is `4.0.0b1`, the first v4 beta; the package root exports exactly the 15 RFC-0004
  names.
- Python 3.11 is the minimum (3.10 reached end of life in October 2026); CI
  tests 3.11 through 3.15, and Linux, Windows, and macOS. A separate job tests
  the declared floor, cryptography 47.0.0.
- Development and release tooling moved to current releases (RFC-0018):
  pytest 9, mypy 2, Ruff 0.17, Hypothesis 6.170, coverage 7.17, build 1.6,
  twine 7, CycloneDX 9, and pre-commit 4; the suite also runs on
  cryptography 50.
- `Protector.seal`, `open`, `inspect`, `rewrap`, `open_range`, and
  `inspect_envelope` declare the `bytearray` and `memoryview` inputs they
  always accepted (RFC-0018).
- String enumerations are `enum.StrEnum`, so `str()` and f-strings of a member
  such as `ErrorCode.AUTHENTICATION_FAILED` produce its value (RFC-0018).
- CI checks the whole repository with Ruff (lint and format), strict mypy for
  the package, tests, and tools, and Bandit with no suppressions; Black and
  changed-files-only checks were removed.
- Every GitHub Action is pinned to a full commit SHA with least-privilege
  permissions; Dependabot keeps pins and tooling current; CodeQL, OpenSSF
  Scorecard, and dependency review run on the repository.
- Releases verify the tag, version, and changelog; build reproducibly;
  generate a CycloneDX SBOM; attest build provenance; and publish through
  PyPI Trusted Publishing from a protected environment.
- 100% line and branch coverage is mandatory: the Platform Matrix combines
  Linux, macOS, and Windows coverage data and fails below 100%. Failure paths
  are covered by fault injection, dead defensive branches were removed, and
  no `pragma: no cover` remains. The minimum cryptography version is 47.0.0.
- Documentation describes only the v4 SDK: the specification, RFCs,
  architecture, evidence, and a generated API reference.

### Removed
- The entire 3.x API surface: the 111-name root facade, the CLI, keystores,
  pipelines, primitive helpers, and the PQC, FHE, ZK, Signal, BLS,
  visualization, code-generation, and formal-export modules. They remain in
  the 3.0.0 release and Git history.
- v3 documentation, `API_CLI_CONTRACT.md`, `RELEASE_NOTES.md`, `setup.py`,
  `setup.cfg`, `tox.ini`, `mkdocs.yml`, `.coveragerc`, and maintenance scripts
  that only applied to v3 modules.

### Fixed
- Failures of `file_sink` were raised as a private class outside the
  documented error families, so `except OperationalError` missed an
  existing output file. Existing output, I/O failures, and misuse are now
  `OperationalError`, and output beyond the sink's bounds is
  `EnvelopeError` (`LIMIT_EXCEEDED`), like every other resource limit.
- `inspect` and `open` raised an untyped `OSError` on Windows for an
  envelope whose `created_at` is near the format maximum (year 9999),
  because `datetime.fromtimestamp` cannot represent it there; found by
  opening JavaScript-sealed envelopes.
- The release SBOM step used a flag CycloneDX 9 no longer accepts; the SBOM
  is now also reproducible from `SOURCE_DATE_EPOCH`.
- A no-overwrite commit that raced a concurrent writer between its link and
  unlink reported `IO_FAILED` instead of `OUTPUT_EXISTS`.

### Security
- A hierarchical provider that lost a race with a concurrent cache eviction
  could wrap a data key under 32 zero bytes; the branch key is now copied
  before the cache shares it (found by the automated review of #204,
  RFC-0035 PROV-8).
- The command line refuses JSON nested more than 32 levels deep, counted
  before parsing, on every Python version.
- From the automated review of #197 to #199: two sinks overwriting one file
  in a process can no longer both succeed (SYS-7); a linked output root is
  refused however it is spelled, with `.` and `..` components refused
  (SYS-8); an exception raised by a caller's own sink surfaces as a
  redacted `OperationalError(IO_FAILED)` (CORE-6); the release workflow
  requires a changelog entry for exactly the version it publishes (SC-5).
- Record framing rules are enforced by one shared generator for open,
  inspect, rewrap, and streams, replacing three copies.
- Typed errors redact detail values and bound detail field names; context,
  envelope, and wrapped-key reprs never render secret-bearing bytes.
- The filesystem sink rejects non-regular destinations and every Win32
  reserved device name, requires a local NTFS volume on Windows, uses
  `F_FULLFSYNC` on macOS, and becomes uncommittable after any unexpected
  failure during a write.
- Security audit (RFC-0031):
  - **High.** Opening, rewrapping, and range reads now unwrap only with
    trusted keys: the `Protector`'s recipient keys and its new
    `decryption_keys`. Before, any recipient of a configured provider was
    tried with the key the envelope named. A key service decrypts with any
    key the caller's credentials can use, so an envelope someone made under
    their own key, shared with the reader, opened as authentic. Aliases
    resolve through `describe_key` (cached for five minutes), and each key
    version is asked at most once.
  - **High.** The AWS KMS provider decrypts with the key the `key_id` names,
    and refuses a recipient whose version names another key. The Google
    Cloud KMS provider refuses a KEM version that is not a version of the
    recipient's key.
  - **Medium.** The Vault Transit provider refuses key names outside
    Vault's grammar before calling hvac, which does not escape `/` or `..`
    in request paths.
  - **Medium.** Distributed quorum recovery searches released shares for a
    combination the integrity tag accepts, so one dishonest custodian cannot
    block recovery. Releases that do not lie on the recovered polynomial
    are discarded and listed in `RecoveryCeremony.rejected`.
  - **Medium.** Google Cloud KMS calls turn the client library's own retry
    off and carry a timeout of the time left before the deadline. The
    library's defaults (60-second retries, and no timeout for `Decapsulate`)
    outlived `provider_timeout_ms` and multiplied the policy's retries. The
    provider is now also tested through the real `google-cloud-kms` client.
  - **High (availability).** The Azure Key Vault provider could not seal
    with the real SDK on Python 3.11 and later: `str()` of the SDK's
    `KeyOperation` enum is `"KeyOperation.wrap_key"`, so no key had wrap
    capability. Enum members are now read by value.
  - **Medium.** Azure Key Vault calls turn the SDK's retry policy off and
    carry connection and read timeouts of the time left before the
    deadline. The provider is now also tested through the real Azure SDK
    pipeline.
  - **Low.** The CLI escapes non-printing characters (C1 controls,
    bidirectional overrides) from envelope fields in text output.
  - `.gitattributes` keeps checksummed vectors byte-exact on Windows
    checkouts.
  - **Medium.** The AWS KMS package advised `retries={"max_attempts": 1}`,
    which botocore reads as one retry, so throttling doubled the policy's
    attempts. The provider now refuses a boto3 client that makes more than
    one attempt per call (`{"total_max_attempts": 1}`), and reports missing
    credentials as `PROVIDER_AUTH_FAILED`. It is now also tested through the
    real boto3 client.
  - Mutation testing made 425 mutants in twelve security-critical modules.
    It found 70 guards and limits that no test pinned; each now has a test.
    377 mutants are detected, and the other 48 are equivalent: each is
    refused next by another check, with the same error.
  - Mutation testing of the five provider distributions made 75 mutants;
    74 are detected and one is equivalent. The eight gaps, all exact
    boundaries (deadlines, KEM ciphertext lengths, key validity instants,
    queue bounds), now have tests.
  - The AWS KMS and Vault Transit READMEs build their clients with timeouts
    inside the policy deadline: boto3 and hvac set timeouts per client, so the
    deadline cannot cut a call in flight short.
- `docs/v4/security/threat-model.md` names the adversaries, trust
  boundaries, and 21 security claims, each with its mechanism and tests;
  `docs/v4/security/audit-scope.md` proposes the external audit. The
  specification's open rule (section 8.2) now states the trusted-key
  selection.

## Unreleased 3.x hardening (superseded by v4, never released)

### Added
- ``sensitive`` parameter for key generation functions returning
  :class:`KeyVault`-wrapped secrets by default.
- Documentation on zeroization limits and Python's memory model.
- Safe PEM helpers: `to_public_pem`, `to_encrypted_private_pem`,
  `load_public_pem`, `load_encrypted_private_pem`, and the explicitly unsafe
  `to_unencrypted_private_pem_unsafe`.
- A documentation claim regression guard that scans project docs, metadata,
  examples, and release notes for unsupported trust and maturity claims.

### Changed
- `to_pem(private_key)` and `pem_to_json(private_key)` no longer export
  plaintext private keys through normal-looking helper paths.
- `LocalKeyStore`, keystore migration, key rotation, and `KeyManager` writes now
  preserve encrypted private keys and require explicit unsafe opt-in for
  plaintext private-key storage or migration.
- CLI key generation/import paths avoid printing private key material by default
  and support file/env/stdin password sources for private-key operations.
- Corrected project positioning to describe the suite as pre-v4 educational and
  research software under active hardening.
- Clarified that the project is not independently audited and is not
  recommended for protecting production secrets.
- Clarified experimental status for PQC, FHE, ZK, Signal demo, BLS,
  visualization, code generation, and fuzzing demos.

### Security
- Removed derived-key, nonce, ciphertext, private-key, plaintext, and shared
  secret leakage from verbose/debug, dry-run, CLI, and structured logging paths.
- Replaced CLI password argument values with prompt/stdin/fd/env/file input
  sources; environment variables and files are documented as less safe
  automation options.
- Hardened AES-GCM file decryption so plaintext is written to a temporary file
  and atomically replaces the requested output only after authentication
  succeeds; failed decrypts leave existing outputs untouched and clean up
  operation-owned temporary files.
- Added v2 file-encryption headers authenticated as AES-GCM AAD. Pre-v2
  versioned and raw legacy files are now decrypt-only compatibility formats
  requiring explicit opt-in.
- Removed pickle-based context serialization/deserialization from homomorphic
  encryption helpers and quarantined FHE under the experimental opt-in API.

### Removed
- Artificial coverage inflation from generated no-op tests and forced execution
  coverage.
- Unsupported coverage claims; project-wide coverage claims will be restored
  only after real test evidence supports them.
- Unsupported security, coverage, release, and supply-chain claims from current
  documentation.
- References to nonexistent `suite.recipes` and `suite.core` public namespaces
  from current user-facing docs.

### Deprecated
- `derive_pbkdf2` alias in `symmetric.kdf` (use `kdf_pbkdf2`; will be removed in v4.0.0).
- Legacy helpers `generate_rsa_keypair_and_save` and `generate_ec_keypair_and_save`
  (use `KeyManager` methods; will be removed in v4.0.0).
- Insecure ciphers `salsa20_encrypt`/`salsa20_decrypt` and experimental `ascon.encrypt`/`ascon.decrypt`
  (use `chacha20_encrypt`/`xchacha_encrypt` or authenticated ciphers like `aes_encrypt`).
- Ambiguous `from_pem` private-key loading (use `load_public_pem` or
  `load_encrypted_private_pem`).

These functions remain temporarily for backward compatibility but emit
`DeprecationWarning` on use.

## [3.0.0] - 2025-08-30
### Major Changes
- Backend-Agnostic Core (Crypto Abstraction Layer)
- Pipeline DSL for Crypto Workflows
- Mypy plugin experiment for selected API checks
- Best-effort zeroization helpers
- Formal model export stubs (ProVerif/Tamarin)
- Auto-Stub Generator for App Skeletons
- Rich Logging & Jupyter Widgets for Visualization
- HSM, YubiKey, PKCS#11, Cloud KMS Plugin Architecture
- Fuzzing Harness & Property-Based Testing
- Release tooling for SBOMs, signatures, provenance metadata, and reproducibility checks

### Breaking Changes
- Old helper modules removed in favor of the Pipeline API.
- Explicit backend selection required.

### Added
- New plugin system for hardware and cloud key managers.
- Stubs generator for application scaffolding.

### Changed
- Documentation reorganized; see [Migration Guide](docs/migration_3.0.md).

### Deprecated
- Direct calls to legacy encrypt/decrypt helpers.

### Removed
- Deprecated functions from the 2.x series.

### Security
- Strengthened secret-handling helpers and timing-sensitive comparisons where
  delegated to reviewed upstream primitives.

### Fixed
- Miscellaneous bugs resolved during refactor.

[Full changelog](https://github.com/Psychevus/cryptography-suite/releases/tag/v3.0.0).

## [2.0.2] - 2025-07-26
### Fixed
- Verified `signed_prekey` during X3DH session initiation for receiver-side validation.
- Improved one-time prekey usage in DH chain (X3DH).
- Added test cases for signed prekey verification and optional one-time prekey handling.

## [2.0.1] - 2025-07-25
### Fixed
- Auto-padding for base32 secrets in OTP to prevent Incorrect padding error
- Improved handling of lowercase and unpadded OTP secrets
### Added
- Tests for real-world OTP misuse and malformed inputs

## [2.0.0] - 2025-07-24
### Added
- SPAKE2 password-authenticated key exchange implementation.
- Signal Protocol messaging utilities.
- BLAKE3 and SHA3 hashing options.
- Command line interface tools.
- Post-quantum cryptography support via Kyber KEM and Dilithium signatures.
- Hybrid RSA/ECIES + AES-GCM encryption helpers.
- XChaCha20-Poly1305 stream cipher when available.
- Audit logging utilities for tracing cryptographic operations.
- `KeyVault` context manager for secure in-memory key handling.
### Changed
- Major refactor into a modular package structure.
- Argon2id is now the default key derivation function.
### Fixed
- Test suite expanded with additional behavioral coverage.

### Deprecated
- ``derive_pbkdf2`` alias in ``symmetric.kdf``. Use ``kdf_pbkdf2`` instead.
- Legacy ``generate_rsa_keypair_and_save`` helper. Use ``KeyManager.generate_rsa_keypair_and_save``.
- Experimental ciphers ``Salsa20`` and ``Ascon`` are not exported via ``__all__``.

### Migration Guide (1.x -> 2.0.0)
- **Argon2id Default**: Password-based encryption now derives keys with
  Argon2id. Set ``kdf="pbkdf2"`` to retain the previous behavior.
- **Package Layout**: Modules reorganized into subpackages like
  ``cryptography_suite.pqc`` and ``cryptography_suite.protocols``.
- **Breaking Changes**: Some helper functions return ``bytes`` when
  ``raw_output=True`` and new exceptions ``MissingDependencyError`` and
  ``ProtocolError`` are raised in edge cases.

## [1.0.0] - 2024-12-04
### Added
- Comprehensive documentation and usage examples.
- Packaging metadata improvements and CI workflow updates.
- Extensive tests for the initial package surface.
### Changed
- Modules refined for better maintainability.
- Security best practices documented.

## [0.1.0] - 2024-11-09
### Added
- Initial release with AES encryption, RSA key management, and SHA-384 hashing.
- PBKDF2 key derivation and secure key storage utilities.
- Basic example usage script and helper utilities.
