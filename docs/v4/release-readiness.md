# Release Readiness

- **Status:** Living report against
  [RFC-0010](rfcs/RFC-0010-release-support-and-assurance.md). It records
  evidence, not approval: promotion to any stage still needs the approvals
  RFC-0010 names.
- **Owner:** Release engineering and security.
- **Last updated:** 2026-11-30

## Summary

The engineering evidence for the alpha stages is complete, and most of the
beta and stable engineering gates are met. What remains is of two kinds:

- **Engineering:** live-service provider tests (beta 2 and Tier 1), and
  exercised incident runbooks (RC3).
- **People and organizations,** which no amount of code can supply: an
  independent audit, an independent security scan, design partners, a
  second maintainer for two-person review and approval, and an independent
  release builder.

| Status | Meaning |
| --- | --- |
| Met | Evidence exists in the repository and runs in CI. |
| Partial | Some of the gate is evidenced; the rest is named. |
| Open | Engineering work not yet done. |
| External | Needs a person or organization outside the project. |

## Staged sequence

| Stage | Entry criteria | Status | Evidence |
| --- | --- | --- | --- |
| `4.0.0a1` | Canonical skeleton; root API and error drafts | Met | 15-name root (`tests/contract/test_root_api.py`), typed error families |
| `4.0.0a2` | Normative envelope specification, parser, vectors | Met | `docs/v4/spec/`, vectors checked against an independent reader |
| `4.0.0a3` | Streaming and atomic paths; initial provider conformance | Met | Transactional sinks with failure injection; `providers.conformance` |
| `4.0.0b1` | Provider and policy contracts functional; migration dry run | Released 2026-11-30 | Published to PyPI through Trusted Publishing with PEP 740 and build-provenance attestations. Contracts are functional; `migrate_legacy` and `cryptosuite migrate` dry-run and publish verified migrations of every v3 content format ([RFC-0033](rfcs/RFC-0033-legacy-migration.md)), and inventory v3 key stores and import v3 keys under the policy ([RFC-0034](rfcs/RFC-0034-key-material-migration.md)). |
| `4.0.0b2` | Supported provider candidates, cross-language vectors, rollback and fault tests | Partial | Four providers tested through their real SDKs; JavaScript implementation and 248-case conformance corpus; fault injection; failed migrations publish nothing and never touch the source. The release workflow builds, checks, attests, and publishes the five provider distributions with the core, at one version. Not yet done: live-service tests, and a PyPI trusted publisher for each provider distribution. |
| `4.0.0rc1` | API, CLI, JSON, and format frozen | Open | The freeze can be enforced (`tests/contract/snapshots/public-surface.txt`); the decision to freeze has not been taken. |
| `4.0.0rc2` | Independent audit complete, remediation landed | External | [Proposed scope](security/audit-scope.md) |
| `4.0.0rc3` | Remediation validated; design-partner soak; release rehearsal | External | |

## Stable release gates

| Gate | Status | Evidence or gap |
| --- | --- | --- |
| Independent design and code audit after freeze, remediation independently validated | External | Internal audit done ([RFC-0031](rfcs/RFC-0031-security-audit.md), F-1 to F-12), with mutation testing of the core (425 mutants) and the provider distributions (75 mutants), every survivor a closed gap or explained; [threat model](security/threat-model.md) and audit scope ready. |
| Fresh independent security scan | External | |
| No unresolved Critical or High finding; accepted risks with owner, rationale, expiry, compensating control | Partial | Every finding of both internal reviews (RFC-0031, and the blind review of [RFC-0035](rfcs/RFC-0035-blind-review.md) with 2 High and 10 Medium) is fixed with a regression test. The residual risks of both have rationale and compensating controls, but no named owner or expiry yet. |
| Design-partner soak with incident and rollback report | External | |
| Cross-language vectors | Met | Python and JavaScript agree on every vector and all 248 corpus cases. |
| Malformed corpora and parser fuzzing | Met | Exhaustive bit-flip and truncation tests; property tests on every untrusted input, 25 times the budget weekly. |
| Provider conformance | Met | `verify_provider` passes through the real AWS, Google Cloud, Azure, and Vault SDKs. |
| Provider live-tier tests | Open | Needs test accounts in each service. |
| Installed-wheel matrix | Met | The full suite runs against an installed wheel on Linux, Windows, and macOS, Python 3.11 and 3.15; Linux also runs 3.12 to 3.14. |
| Migration rollback | Met | A migration publishes only a verified envelope, atomically, and never modifies its source; every failure, including cancellation, leaves nothing behind (`tests/integration/test_legacy_migration.py`). Rollback after promotion is the caller's backup, as RFC-0008 specifies. |
| API and CLI snapshots | Met | `tools/api_snapshot.py --check` in the test suite. |
| Redaction | Met | `tests/unit/test_security_contracts.py`, `tests/unit/test_hardening_regressions.py` |
| Failure-atomic file tests | Met | Phase 4A failure-injection matrix on all three platforms. |
| Full-SHA action pins; no mutable fetched executable | Met | Every workflow action is pinned to a commit SHA (RFC-0031 supply-chain review). |
| Locked and audited build inputs | Met | `requirements-dev.txt`, `requirements-release.txt`; `pip-audit` in the quality gate. |
| Trusted publishing, attestations, SBOM, provenance | Met | `.github/workflows/release.yml`: Trusted Publishing, PEP 740 and build-provenance attestations, CycloneDX SBOM, for the core and every provider distribution. |
| Protected release environment and tags | Met | The workflow requires the `pypi` environment and a tagged commit of `main`, and verifies artifact digests before attesting and publishing. Applied 2026-11-30: the `pypi` environment requires a reviewer with no administrator bypass and deploys only `v*` tags; only administrators can create, move, or delete tags; `main` accepts changes only through pull requests and refuses force pushes and deletion; releases are immutable; each PyPI trusted publisher is bound to its own protected environment (`pypi` for the core, `pypi-<provider>` for each provider distribution). |
| CODEOWNERS and two-person review | Partial | CODEOWNERS exists but names one maintainer; two-person review needs a second one. |
| Independent, reproducible release builds | Partial | Builds use a hashed environment and are byte-for-byte reproducible, compared across Linux, Windows, and macOS in CI (`tools/reproducible_build.py`); no independent builder yet. |
| No labs, demo, or fake provider in artifacts | Met | `tests/artifact/test_artifact_contract.py` |
| No unsupported FIPS, HSM, audit, or production claim; documentation matches evidence | Met | `tests/contract/test_trust_claims.py`; documentation code runs in `tests/contract/test_documentation.py`. |
| Two approvers of the exact artifact digests | External | Needs a release engineer and an independent security approver. |
| Incident readiness: runbooks exercised before RC3 | Partial | [Runbooks](../guide/runbooks.md) are written; none has been exercised. |

## Next steps, in order

1. Set up test accounts and live-service tests for each provider candidate.
2. Recruit a second maintainer, an auditor, and design partners; then freeze
   the format and the public surface at RC1.
3. Rehearse the incident runbooks and a release.
