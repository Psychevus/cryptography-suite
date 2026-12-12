# Security Policy

## Supported versions

| Version | Status | Security fixes |
| --- | --- | --- |
| `4.0.0rc1` and later release candidates | Release candidate under public review, not independently audited | Fixed on `main` and in the next release candidate; no backports |
| `4.0.0b1` and `4.0.0b2` | Superseded betas | None; upgrade to the latest release candidate |
| 3.x (PyPI 3.0.0) | Retired educational toolkit | None. Known weaknesses are documented in [docs/v4/baseline/security-findings.md](docs/v4/baseline/security-findings.md); do not use 3.x to protect real data |

The v4 support windows, LTS line, and release gates are defined in
[RFC-0010](docs/v4/rfcs/RFC-0010-release-support-and-assurance.md), as
amended by [RFC-0036](docs/v4/rfcs/RFC-0036-community-review-release-path.md),
and take effect at 4.0.0. To review the code, rebuild a release, or try it
before then, see the [review guide](docs/v4/security/review-guide.md).

## Reporting a vulnerability

Report suspected vulnerabilities privately through
[GitHub Security Advisories](https://github.com/Psychevus/cryptography-suite/security/advisories/new)
or by email to **psychevus@gmail.com** with the subject
`SECURITY: cryptography-suite`. Do not open public issues for exploitable
problems before coordinated disclosure.

Please include the affected commit or version, a minimal reproduction, and
the impact you observed. Envelope-format issues are most useful with the
smallest envelope bytes that trigger them.

| Step | Target |
| --- | --- |
| Acknowledgement | 5 business days |
| Status updates | At least every 14 days |
| Coordinated disclosure | Within 90 days when feasible |

## What is in scope

- The envelope format and suite 1 (`docs/v4/spec/envelope-format.md`):
  confidentiality, integrity, key and context commitment, record ordering,
  truncation, range reads, and parser resource limits.
- `Protector`, `Policy`, the choice of trusted keys, provider-call handling,
  typed-error redaction, and audit-event content.
- The HPKE, quorum, and hierarchical providers in `cryptography_suite`, and
  the AWS KMS, Google Cloud KMS, Azure Key Vault, HashiCorp Vault, and
  OpenTelemetry distributions in `packages/`.
- The signed audit chain, COSE-HPKE (`cryptography_suite.cose`), the
  `cryptosuite` command, and the JavaScript implementation in
  `interop/javascript`.
- The transactional filesystem sink: traversal, links, identity, permissions,
  atomic publication, and durability claims.
- The release pipeline: provenance, signing, and publication controls.

Out of scope: vulnerabilities in pyca/cryptography, OpenSSL, the cloud SDKs,
or the key services themselves (report them upstream), and the retired 3.x
toolkit.

## Assurance status and known limits

The adversaries, trust boundaries, and security claims, each with the tests
that support it, are in
[docs/v4/security/threat-model.md](docs/v4/security/threat-model.md). The
internal audit and its findings are in
[RFC-0031](docs/v4/rfcs/RFC-0031-security-audit.md), and the proposed scope
of the external audit in
[docs/v4/security/audit-scope.md](docs/v4/security/audit-scope.md).

- No independent security audit has been completed. Under
  [RFC-0036](docs/v4/rfcs/RFC-0036-community-review-release-path.md), the
  planned 4.0.0 release requires the `community-reviewed` gates. A published
  external audit and independently validated fixes are required for `audited`.
- A hybrid wrap protects one recovery path. Other recipients, historical
  wraps, threshold recovery, and backups need their own assessment. See the
  [quantum threat model](docs/v4/research/quantum.md).
- The envelope format, the public API, the command line, and the JSON
  documents are frozen for 4.0 as of 4.0.0rc1; a change to any of them
  restarts the public review.
- Python cannot guarantee that secret material is erased from memory. The
  SDK overwrites the buffers it owns (best effort only).
- Constant-time behavior is claimed only for the commitment and MAC
  comparisons named in the specification and for primitives provided by
  pyca/cryptography.
- Providers are trusted to wrap and unwrap data keys correctly and to bind
  them to the protected header; a malicious provider is out of scope.
- Envelopes and COSE-HPKE messages authenticate their recipients, not their
  sender: anyone who can wrap to a recipient key can seal to it.
- No FIPS validation, certification, or compliance claim is made.
