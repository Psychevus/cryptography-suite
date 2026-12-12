# Verification record

**Date** — 12 December 2026. **Scope** — local branch based on
`35444b8c12a4666b3ab4596c7c05fbbce15491a2`, plus a separate clean rebuild
of the immutable RC1 tag. The [machine-readable record](https://github.com/Psychevus/cryptography-suite/blob/main/docs/v4/research/verification-record.json)
lists observed GitHub run IDs, outcomes and all artifact digests. The record
itself is an unsigned local observation. Verify against original sources.

## Rebuild and provenance

1. Rebuilt all wheels and sdists using CPython 3.13.2 on Windows x64, a new
   environment with the hashed build backend, default epoch, and
   `tools/reproducible_build.py --no-isolation` on tag `v4.0.0rc1`.
   An initial CRLF export matched **0/12**. Comparing wheel entries located
   line-ending changes in copied source files. A separate export from
   `git -c core.autocrlf=false archive` matched **12/12** SHA-256 digests on
   both [GitHub](https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1)
   and the corresponding [PyPI release metadata](https://pypi.org/project/cryptography-suite/4.0.0rc1/).
   This is a local rehearsal, not the RFC-0036 external rebuild.
2. Verified the GitHub provenance of those 12 local files and the downloaded
   SBOM with `gh attestation verify` constrained to the repository, release
   workflow, tag ref and source revision. **13/13** passed. The SBOM was
   verified as downloaded. Its bytes were not independently rebuilt.
   The provenance check does not verify each PyPI-side attestation.
3. Repeated the modified-source build in two separate directories. Twelve
   hashes agreed across builds. Twine's strict checks passed. The new SBOM
   rehearsal generated a CycloneDX inventory including all six distributions,
   the three pinned runtime packages and the environment's pip.
   `tools/release_lint.py --expect-version 4.0.0rc1` accepted that set.
   The risk-expiry lint also passed. Both workflow consumers' shell checks
   were run offline against the generated SBOM. Each accepted the correct
   SHA-256 digest and rejected a different digest and an empty value.
   These shell tests do not exercise job outputs on a hosted runner.
   These local development builds differ from the published release and must
   not be uploaded as RC1.

Follow the [review guide](../security/review-guide.md) for a clean checkout.
With the locally rebuilt core wheel, verify the expected source and workflow.

```console
gh attestation verify dist/cryptography_suite-4.0.0rc1-py3-none-any.whl --repo Psychevus/cryptography-suite --signer-workflow Psychevus/cryptography-suite/.github/workflows/release.yml --source-ref refs/tags/v4.0.0rc1 --source-digest eab9f0c91fbe7433b0a90b91d732e078d34df8b1
```

## Compatibility and controls

| Environment or check | Local result and limits |
| --- | --- |
| Windows x64, Python 3.13.2, cryptography 50.0.0, OpenSSL 4.0.1 | 244 passed, one symlink privilege skip in selected HPKE, legacy, vector, migration, audit and GCP SDK tests. |
| Existing 50.0.2, OpenSSL 4.0.3 | Original RC documentation, trust claims and public surface passed 67 tests before this work. The initial local migration controls also executed. |
| PR 222 lock, 51.0.0, OpenSSL 4.1.1 | 208 passed, one symlink skip and four DSA warnings on the selected HPKE, Wycheproof, legacy, COSE, hybrid audit, GCP SDK and envelope tests. The selection predates the new lab tests. |
| Candidate 51.0.1, OpenSSL 4.1.1 | Clean hash-checked development install with the five integrations and `pip check`. The [migration benchmark and verification sample](migration.md) were generated on this backend. |
| Runtime dependencies and tooling | Compared the SHA-256 sets of 210 lock entries across six files, 144 distinct package/version pairs, with non-yanked PyPI files. No differences observed. `pip_audit -r requirements.txt --strict` reported no known vulnerabilities in the resolution checked. This check is not a guarantee for every platform or future release. |
| Cross-language checks | Python 248/248 conformance cases, envelope vector and corpus regeneration checks, 36/36 Node tests. Applicable Python and JavaScript tests cover malformed and tampered examples. No cross-language claim for the new receipt follows from this. |
| Release tooling | The release lock targets Linux 3.13. On Windows a direct resolution stopped at missing colorama. For a local-only rehearsal the two Windows-specific entries for colorama and pywin32-ctypes were supplied with their existing development-lock hashes. The release environment then passed `pip check`. No hash check was disabled. |

The development run with `CS_REQUIRE_NODE=1` and `python -m pytest -q`
recorded 1,708 passes, 14 Windows-specific skips (POSIX behaviour or symlink
privileges) and four upstream DSA deprecation warnings in the legacy key
reader and its tests in 236.33 seconds. This run preceded the additional
workflow trigger regression. The focused lock and workflow suite then
passed 19 tests. The checks include migration regressions, SBOM checks and
previously fixed cases. An earlier dependency overlay interfered with a
child install. The clean environment passed the isolated wheel test with
isolated-mode pip, pinned inputs and offline package resolution.

For the second full run a new Windows 3.13.2 environment installed the
hashed development dependencies and six locally built wheels with
`--no-index --no-deps`. The interpreter resolved the SDK under that
environment's `site-packages`. With Node required, **1,709 passed, 14 skipped,
four DSA warnings** in 289.83 seconds. This includes the new trigger test.
All 56 wheel members outside the metadata directories were identical
between those wheels, the final packaging rehearsal and the RC1 rebuild.
Subsequent documentation changes affect package metadata. The final
artifact contract was therefore checked again against a new build.

Ruff lint and formatting, strict mypy, Bandit on the runtime and integrations,
the public snapshot check and a Sphinx HTML build with warnings fatal passed.
The local smoke checks call the seven fuzz harnesses on seeds and mutations.
The Docker engine was unavailable, so no local ClusterFuzzLite campaign ran.
The initial [PR 225 platform run](https://github.com/Psychevus/cryptography-suite/actions/runs/48973636008)
passed the combined gate at `cd6eb52`. The [quality run](https://github.com/Psychevus/cryptography-suite/actions/runs/48973636001)
also passed. These runs precede the dedicated wheel matrix. No release,
live-service trial, destructive key operation or infrastructure configuration
change was made.

## Continuous fuzzing

The [11 December scheduled job](https://github.com/Psychevus/cryptography-suite/actions/runs/48846615899/job/150200655502)
downloaded nonempty corpora and saved seven artifacts. The counts below
measure reuse at startup. They do not measure branch coverage or the
number of distinct behaviours explored.

| Harness in `fuzz/` | Entry points exercised | Corpus elements loaded |
| --- | --- | --- |
| `fuzz_envelope` | Envelope inspection and authenticated reads | 351 |
| `fuzz_cbor` | Envelope and COSE CBOR decoders | 968 |
| `fuzz_cose` | COSE-HPKE reader | 664 |
| `fuzz_documents` | Policy, branch-key records, quorum messages and CLI JSON | 426 |
| `fuzz_audit_chain` | Audit-chain verification | 320 |
| `fuzz_keys` | HPKE keys and legacy key material | 89 |
| `fuzz_legacy_files` | Legacy content readers | 39 |

The [PR job](https://github.com/Psychevus/cryptography-suite/actions/runs/48973636019/job/150629899924)
also exposes a supply-chain boundary. The pinned upstream
[build action](https://github.com/google/clusterfuzzlite/blob/884713a6c30a92e5e8544c39945cd7cb630abcd1/actions/build_fuzzers/action.yml)
and [run action](https://github.com/google/clusterfuzzlite/blob/884713a6c30a92e5e8544c39945cd7cb630abcd1/actions/run_fuzzers/action.yml)
refer to `clusterfuzzlite-build-fuzzers:v1` and
`clusterfuzzlite-run-fuzzers:v1` under `gcr.io/oss-fuzz-base/`.
Those tags may resolve to different bytes across jobs. Pinning the project's
Python builder alone cannot fix that. Prefer a reviewed upstream revision
that uses image digests. The fuzz jobs have read-only repository permissions
and their outputs do not feed the release artifact build.

## Repeatability of the experiment

In another clean environment the published 4.0.0rc1 core wheel was installed
with its verified SHA-256 and the minimal locked runtime. The same source
tools ran all three controls and the SDK-free receipt checker successfully.
The retained sample also verified with the SDK absent from the module path
and only pyca 51.0.1 and its dependencies available.
During concurrent builds the second 65,536-byte run measured medians of
2.280 ms for rewrap and 22.817 ms for signed migration, compared with
0.753 and 10.276 ms in the [original measurements](migration.md).
The conclusions about key continuity reproduced. Neither timing is a
service-level objective or a controlled estimate of backend overhead.

## Re-run locally

```console
python -m pip check
python -m pytest -q
python tools/api_snapshot.py --check
python tools/generate_envelope_vectors.py --check
python tools/conformance.py generate --check
python tools/conformance.py check
python -m tools.pq_migration
python -m tools.pq_benchmark
python -m ruff check src tests tools packages examples fuzz
python -m ruff format --check src tests tools packages examples fuzz
python tools/verify_docs_references.py
```

Use the full typing and dependency checks in
[CONTRIBUTING](https://github.com/Psychevus/cryptography-suite/blob/main/CONTRIBUTING.md).
Run `npm test` from `interop/javascript`. Build the manuals with
`python -m sphinx -b html -W --keep-going docs docs/_build/html` after
installing the hashed documentation and build tools separately from
development packages. The [assessment](assessment.md) lists the outstanding
external gates.
