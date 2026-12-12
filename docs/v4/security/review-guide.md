# Review Guide

- **Status:** Open call for review under
  [RFC-0036](../rfcs/RFC-0036-community-review-release-path.md). The review
  period runs at least 60 days from the RC1 announcement. Record the
  announcement, public calls and any restart in the
  [release report](../release-readiness.md).
- **Owner:** Security owner.
- **Last updated:** 2026-12-12

cryptography-suite 4 is an envelope-encryption SDK, and it is
**not independently audited**. Before 4.0.0, the project asks people outside it
to review, rebuild, and try it. This page says how, and how each kind of
help is recorded. Every contribution below is credited by name in the
release notes, unless you ask otherwise.

## Outreach draft

The following text can be adapted for an applied cryptography forum, a
Python security community or a reproducible builds group after checking
their posting rules. A draft does not count as a public call.

> **Independent review requested for cryptography-suite 4.0.0rc1**
>
> We are testing a Python envelope encryption SDK before its first stable
> v4 release. The format and public interfaces are frozen. The release
> candidate is not independently audited. Please use synthetic data only.
>
> Can you check one format or recovery assumption, reproduce the twelve
> distribution hashes, or seal and reopen a synthetic record through a real
> key service you control? Each is helpful on its own. Include the revision,
> scope, outcome and any stake in the project. Please report exploitable
> issues through the private advisory channel.
>
> [Release and reporting forms](https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1)
> · [Review instructions](https://github.com/Psychevus/cryptography-suite/blob/main/docs/v4/security/review-guide.md)
> · [Private disclosure](https://github.com/Psychevus/cryptography-suite/security/advisories/new)

## 1. Review the code

Pick any part, any depth. A focused hour on one parser is as welcome as a
week on the whole core.

1. **Scope.** [audit-scope.md](audit-scope.md) splits the code into three
   tiers and lists eleven questions; Tier 1 (about 2,900 lines: the
   envelope codec, the suite, the CBOR codec, `Protector`, and the HPKE
   recipients) matters most. The claims to break are in
   [threat-model.md](threat-model.md), each linked to its tests.
2. **Set up.**

   ```console
   git clone https://github.com/Psychevus/cryptography-suite.git
   cd cryptography-suite
   python -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
   python -m pip install --no-deps --no-build-isolation -e . -e packages/cryptography-suite-aws-kms -e packages/cryptography-suite-gcp-kms -e packages/cryptography-suite-azure-keyvault -e packages/cryptography-suite-hashicorp-vault -e packages/cryptography-suite-opentelemetry
   python -m pytest
   ```

   The specification and its vectors are in `docs/v4/spec/`; the
   JavaScript implementation in `interop/javascript/` reads and writes the
   same format independently.
3. **Read the internal reviews last.** RFC-0031 and RFC-0035 record what
   the maintainers already found. Reading them first would steer you toward
   the same places.
4. **Report.**
   - Anything exploitable: privately, through
     [a security advisory](https://github.com/Psychevus/cryptography-suite/security/advisories/new),
     as `SECURITY.md` describes.
   - Everything else: a public issue with the label `review`.
5. **Publish your review,** even if you found nothing, with the
   [External review form](https://github.com/Psychevus/cryptography-suite/issues/new?template=external-review.yml):
   an issue titled `Review: <area>` with:
   - the commit you reviewed;
   - the scope (files, or questions from the audit scope);
   - your method and the time you spent;
   - your findings, or "none";
   - whether you have any stake in the project.

   A review counts toward RFC-0036's external-review gate if its author is
   not a maintainer and has no stake in the project.

## 2. Rebuild a release

Compare all six wheels and six source archives with the published SHA-256
digests. Use CPython 3.13 and a fresh checkout. For each tag, set line endings
**before** checkout. A Windows clone with automatic CRLF conversion changes
the packaged source bytes. Changing the setting later leaves those files
unchanged. Leave `SOURCE_DATE_EPOCH` unset to use the release default.
The commands use the original review tag. To check a later published
candidate, substitute its tag and use a separate directory. Compare every
digest with that exact release.

```console
git clone -c core.autocrlf=false --branch v4.0.0rc1 https://github.com/Psychevus/cryptography-suite.git rebuild-rc1
cd rebuild-rc1
git rev-parse HEAD
python -m venv build-env
build-env/bin/python -m pip install --require-hashes --only-binary :all: -r requirements-build.txt
build-env/bin/python tools/reproducible_build.py --no-isolation
sha256sum dist/*
```

(On Windows, use `build-env\Scripts\python` and `Get-FileHash dist\*`.)
For another release, substitute its tag. Check the revision against the
release before installing anything. For RC1 the commit is
`eab9f0c91fbe7433b0a90b91d732e078d34df8b1`. Compare with the
[release assets](https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1).
For a separate provenance check, use
`gh attestation verify dist/cryptography_suite-4.0.0rc1-py3-none-any.whl --repo Psychevus/cryptography-suite`
and check the signer workflow and source revision. A match does not
establish that the source is secure. Record mismatches too, and
post them with the
[Independent rebuild form](https://github.com/Psychevus/cryptography-suite/issues/new?template=rebuild.yml),
an issue titled `Rebuild: v<version>`, with your platform and Python
version.

## Installed-wheel evidence

This is a compatibility check for gate 8d. The independent rebuild above
is a different exercise. Build creates one set of six wheels and passes
its fingerprint to each consumer. The public
[GitHub runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
cover five targets. Use a disposable Windows 11 environment for the sixth.
Never attach a workstation as a runner for arbitrary PRs.

| Target | CPython minors | Evidence |
| --- | --- | --- |
| Ubuntu 24.04 x64 and arm64 | 3.12, 3.13, 3.14 | Six Build reports |
| macOS 14+ Intel and Apple silicon | 3.12, 3.13, 3.14 | Six Build reports |
| Windows Server 2025 x64 | 3.12, 3.13, 3.14 | Three Build reports |
| Windows 11 x64 | 3.12, 3.13, 3.14 | Three operator reports |

The [first Intel run](https://github.com/Psychevus/cryptography-suite/actions/runs/48975557063/job/150636266120)
stopped at the missing pyca wheel. On that target only, Build compiles
the same hash-locked `cryptography` source distribution using its Cargo
lock, Rust and OpenSSL on the hosted runner, and separately hashed Python
build tools. The resulting runtime wheels are installed offline in a fresh
environment and never published. The six project wheels must still be
identical across all targets. Compare the reported OpenSSL versions too.

For Windows 11 use the reviewed checkout. Place its six verified wheels
under `dist`. Obtain the wheel fingerprint separately from the trusted
build output. A local rehearsal can run
`python -I tools/check_installed_wheels.py digest`, which only identifies
the current files. Keep the approved fingerprint independent of the files
being checked when evaluating a release.

```powershell
# Set $expected to the approved fingerprint first. Use PowerShell 7.3+.
# Start with a new reports folder for this build.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
foreach ($minor in '3.12', '3.13', '3.14') {
    $envPath = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    py "-$minor" -m venv $envPath
    $python = Join-Path $envPath 'Scripts\python.exe'
    & $python -I tools/check_installed_wheels.py verify --expected $expected
    & $python -I -m pip install --require-hashes --only-binary :all: -r fuzz/requirements.txt
    $wheels = (Get-ChildItem dist -Filter '*.whl' -File).FullName
    & $python -I -m pip install --no-deps --no-index $wheels
    & $python -I -m pip check
    $folder = New-Item -ItemType Directory -Path "reports/windows-11-x64-$minor"
    & $python -I tools/check_installed_wheels.py smoke --target windows-11-x64 --python $minor --expected $expected |
        Set-Content -Encoding utf8 -LiteralPath (Join-Path $folder.FullName 'wheel-test.json')
}
```

Check the Build run's repository, event, source commit and conclusion.
Download its 15 `wheel-test-*` artifacts into separate subdirectories of
`reports`. Compare the six SHA-256 values in all 18 reports with the
intended build using
`python -I tools/check_installed_wheels.py matrix --reports reports --expected "$expected"`.
This verifies consistency. A fabricated report could still pass, so retain
the original output, commit and workflow URL. The probe checks module
locations, distribution versions, CLI status, three local recipient types,
context rejection and hybrid signing. It makes no cloud calls. The full
test and combined coverage jobs remain separate.

### RC2 results

The [build on the RC2 preparation commit](https://github.com/Psychevus/cryptography-suite/actions/runs/48984104869)
produced the same six wheels and six source archives as a local build
from an LF checkout of `ed2976e0b1701732f4e00b5b49974be94d58b0fc`.
All 15 hosted reports and three local Windows 11 reports matched those
wheels. See the [version and digest record](https://github.com/Psychevus/cryptography-suite/blob/main/docs/v4/security/rc2-verification.json).
The local checks also compared the SHA-256 values in each installed
distribution's `direct_url.json` with the corresponding wheel.

Every probe used cryptography 51.0.1. The three Intel macOS environments
built it from source against OpenSSL 3.6.3. The other 15 reported OpenSSL
4.1.1. All probes checked both hybrid variants, the classical case, tenant
separation, hybrid signatures and the installed CLI. They did not call a
key service. This is a maintainer-side comparison. An independent person
must still rebuild a published tag and report the results. Recheck all
digests against the intended release before relying on this record.

## Rechecking the ClusterFuzzLite inputs

The [9 December](https://github.com/Psychevus/cryptography-suite/actions/runs/48331592697/job/148401283974),
[10 December](https://github.com/Psychevus/cryptography-suite/actions/runs/48599434751/job/149341218197)
and [11 December](https://github.com/Psychevus/cryptography-suite/actions/runs/48846615899/job/150200655502)
jobs ran the same revision of main. The two upstream `v1` tags each
resolved to three different manifest digests across those runs.
The workflow now references the images directly by SHA-256. The initial
pair was also used by the [successful PR 225 job](https://github.com/Psychevus/cryptography-suite/actions/runs/48976097875/job/150637796487).

For updates, compare the entry points and environment variables with the
upstream [build](https://github.com/google/clusterfuzzlite/blob/884713a6c30a92e5e8544c39945cd7cb630abcd1/actions/build_fuzzers/action.yml)
and [run](https://github.com/google/clusterfuzzlite/blob/884713a6c30a92e5e8544c39945cd7cb630abcd1/actions/run_fuzzers/action.yml)
definitions. Review the publisher, source changes and both manifests.
Use Docker's [digest form](https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest-immutable-identifier)
in both jobs. Check a PR and a main batch, including all seven corpus
downloads and batch uploads. The Python builder is separately pinned in
`.clusterfuzzlite/Dockerfile`. Identical wrapper images do not guarantee
a hermetic runner or establish that a publisher is trustworthy.

## 3. Try it

The [trial worksheet](service-trial.md) includes a synthetic readback check
and a separate procedure for confirming actual service use.

Seal and open data through a real key service (AWS KMS, Google Cloud KMS,
Azure Key Vault, or Vault Transit) with a release candidate, on synthetic
data only. The [key-services guide](../../guide/key-services.md) has the
setup. Report what worked, what did not, and what was unclear with the
[Trial form](https://github.com/Psychevus/cryptography-suite/issues/new?template=trial.yml),
an issue titled `Trial: <key service>`.

## What happens to findings

Every finding is fixed with a regression test, or recorded as a residual
risk with an owner, a rationale, an expiry, and a compensating control in
the [risk register](risk-register.md).
`4.0.0` waits until no Critical or High finding is unresolved.
`docs/v4/release-readiness.md` tracks every gate.
