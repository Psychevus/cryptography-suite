# Support and compatibility

This page states what is supported today and what each release stage
promises. The binding contract is
[RFC-0010](../v4/rfcs/RFC-0010-release-support-and-assurance.md), as
amended by
[RFC-0036](../v4/rfcs/RFC-0036-community-review-release-path.md); the
current evidence for each of its gates is in the
[release readiness report](../v4/release-readiness.md).

## Release stage

`4.0.0rc2` is the second release candidate. Releases advance through
alphas, betas, and release candidates, and each stage has entry criteria:

| Stage | What it promises |
| --- | --- |
| `4.0.0aN` | The API, the CLI, and the format may change. |
| `4.0.0bN` | Provider and policy contracts are functional; changes are announced in the changelog. |
| `4.0.0rc1` | The public API, the CLI, the JSON schemas, and the envelope format are frozen, and a public review of at least 60 days starts. A change to any of them restarts it. |
| `4.0.0rc2` | Every Critical and High finding reported so far is fixed with a regression test. Every in-scope parser runs under continuous coverage-guided fuzzing. |
| `4.0.0rc3` | The review period has ended, and at least one external review and one external trial are published. The incident runbooks have been exercised. |
| `4.0.0` | Every stable gate of RFC-0036 is evidenced; the assurance level is `community-reviewed`. |

## Compatibility promises

From the first release candidate:

- **Envelopes.** Every envelope of format major version 4 stays readable for
  the whole v4 support window. Its bytes and their meaning never change; new
  suites or critical fields are added only with new vectors and are refused,
  not misread, by older readers.
- **API.** The root API, the documented public submodules, the CLI commands,
  options, and exit codes, and the JSON schemas follow semantic versioning.
  `tests/contract/snapshots/public-surface.txt` records all of them, and any
  change to it is reviewed.
- **Deprecations** come with a warning, a changelog entry, a migration path,
  and at least two minor releases and twelve months before removal. Unsafe
  behavior may be disabled sooner, by a security release with an advisory.
- **Support windows.** Each 4.x minor receives fixes for 18 months, or six
  months after the next minor, whichever is longer. 4.0 is the first
  long-term support line: security fixes for 36 months after its release, and
  critical fixes to migration readers for 48 months.

Before the first release candidate, an envelope written by one pre-release is
not guaranteed to open in the next. From `4.0.0rc1` on, the format is frozen
for 4.0.

## Python and platforms

| | Tested in CI today | Supported at 4.0.0 |
| --- | --- | --- |
| Python | 3.11 to 3.15 on Linux; 3.11 and 3.15 on Windows and macOS | 64-bit CPython 3.12, 3.13, and 3.14 |
| Linux | Ubuntu, x86-64 | Ubuntu 24.04 LTS, x86-64 and arm64 |
| Windows | Windows Server, x86-64 | Windows 11 and Windows Server 2025, x86-64 |
| macOS | Apple silicon | macOS 14 and later, Apple silicon and x86-64 |

CI runs the full suite with editable packages. The suite includes an
isolated test of a built wheel and a rebuild from the source distribution.
The [installed-wheel matrix](../v4/security/review-guide.md#installed-wheel-evidence)
also exercises one common build on the 15 hosted combinations of OS,
architecture and stable-target Python minor. Windows 11 evidence is
collected separately on a client system.
Intel macOS requires a [source build of the dependency](../guide/installation.md#requirements)
with the current `cryptography` pin.
Installed-wheel evidence for each promised platform and interpreter remains
a [stable release gate](../v4/release-readiness.md). Other Python
implementations, 32-bit systems, mobile, and WebAssembly are outside the
Python support policy. See the [JavaScript implementation](../guide/javascript.md)
for browsers and edge runtimes.

| Dependency | Version |
| --- | --- |
| pyca/cryptography | 50.0.0 or later; CI also tests against 50.0.0 itself |
| ML-KEM and ML-DSA | A pyca/cryptography build whose OpenSSL provides them (the official 50.0.2 wheels do) |

`cryptosuite doctor` reports, without any network call, the versions in use,
whether ML-KEM and FIPS mode are available, the envelope format and suites
this build reads and writes, and the JSON schemas it speaks.

## Key-service providers

RFC-0010 defines four tiers:

| Tier | Meaning |
| --- | --- |
| Tier 1, supported | Live integration and fault tests on every release candidate, an owner on call, conformance, and a security review. |
| Tier 2, preview | Conformance and sandbox tests; no production support promise. |
| Development and test | Local or fake services only. |
| External | Maintained elsewhere; only core compatibility is promised. |

| Provider | Status | Evidence today |
| --- | --- | --- |
| AWS KMS | Tier 2 candidate | Conformance kit and the real boto3 client against an in-process KMS |
| Google Cloud KMS | Tier 2 candidate | Conformance kit and the real client library against an in-process transport |
| Azure Key Vault and Managed HSM | Tier 2 candidate | Conformance kit and the real SDK pipeline against an in-process service |
| HashiCorp Vault Transit | Tier 2 candidate | Conformance kit and the real hvac client over an in-process HTTP transport |
| HPKE, quorum, hierarchical keys | Part of the core | Conformance kit, vectors, and property tests |

No provider is Tier 1 yet: that needs live-service tests against real
accounts on every release candidate. Until then, run
`verify_provider` against a test key in your own environment before relying
on a provider.

## Security support

Report vulnerabilities as described in
[SECURITY.md](https://github.com/Psychevus/cryptography-suite/blob/main/SECURITY.md):
acknowledgement within five business days, status updates at least every 14
days, and coordinated disclosure within 90 days when feasible. Until 4.0.0,
fixes land on `main` only.

The retired 3.x toolkit receives no fixes; see
[Migrating from version 3](../guide/migrating-from-v3.md).
