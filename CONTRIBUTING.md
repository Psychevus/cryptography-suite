# Contributing

Thank you for helping build `cryptography-suite`. The project is a small,
policy-driven envelope encryption SDK; its design contracts are the
[v4 RFCs](docs/v4/rfcs/) and the
[envelope specification](docs/v4/spec/envelope-format.md). A change that
alters a contract needs an RFC or a specification amendment first. The code
style is in [STYLEGUIDE.md](STYLEGUIDE.md).

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation -e . -e packages/cryptography-suite-aws-kms -e packages/cryptography-suite-gcp-kms -e packages/cryptography-suite-azure-keyvault -e packages/cryptography-suite-hashicorp-vault -e packages/cryptography-suite-opentelemetry
pre-commit install
```

`requirements-dev.txt` holds every package the checks need, the package's
runtime dependency, and its build backend, pinned by hash for Linux, macOS,
and Windows on CPython 3.11 to 3.15; the packages themselves then install
without dependencies (see [Dependencies](#dependencies)).

Python 3.11 or newer is required. The JavaScript implementation needs
Node.js 20 or newer (`cd interop/javascript && npm test`).

## Checks (identical to CI)

```bash
python -m ruff check src tests tools packages examples fuzz
python -m ruff format --check src tests tools packages examples fuzz
python -m mypy src/cryptography_suite packages/cryptography-suite-aws-kms/src packages/cryptography-suite-gcp-kms/src packages/cryptography-suite-azure-keyvault/src packages/cryptography-suite-hashicorp-vault/src packages/cryptography-suite-opentelemetry/src tests tools examples fuzz
python -m bandit -q -r src/cryptography_suite packages
python -m pip_audit -r requirements.txt --strict
python tools/generate_envelope_vectors.py --check
python tools/conformance.py generate --check
python tools/api_snapshot.py --check
python -m pytest --cov=cryptography_suite --cov-branch --cov-config=pyproject.toml --cov-fail-under=0
```

CI runs these on every pull request, the full suite on Python 3.11 through
3.15, and the suite again on Linux, Windows, and macOS. Every check is
required; none is limited to changed files, and no rule is suppressed
globally. A scheduled job runs the property tests with 25 times the budget.

## Coverage is 100%, always

Line **and** branch coverage must stay at 100%. The Platform Matrix workflow
combines the coverage data of the Linux, macOS, and Windows jobs and fails
below 100%, because each operating system executes only its own half of
`_internal/filesystem.py`; a run on one machine therefore reports less than
100% (hence `--cov-fail-under=0` locally). Every pull request adds the tests
that keep the combined figure at 100%:

- cover failure paths with real fault injection (monkeypatched OS calls on
  POSIX, Win32 API calls on Windows, misbehaving providers, crafted
  envelopes) rather than excluding them;
- delete code that cannot run instead of hiding it;
- `pragma: no cover` is not used. The only exclusion is the body of
  `Protocol` classes, which are typing declarations and never execute.

## Public surface

`tests/contract/snapshots/public-surface.txt` records every public name,
signature, enum value, and error code, the CLI's commands, options, and exit
codes, and the format and schema identifiers. A change to any of them fails
`tools/api_snapshot.py --check`. If the change is intended, regenerate the
snapshot with `--update`, and describe the change in `CHANGELOG.md`; after
the first release candidate, it must also follow the deprecation policy.
Changing the frozen API, CLI, JSON or envelope format restarts public review
under RFC-0036. Source-tree experiments in `tools/` stay out of the SDK.

## Reviewing dependency updates

Review major upgrades individually. Keep the supported minimum in
`pyproject.toml`, `requirements.txt`, the oldest lock and its CI assertion
aligned. A higher test pin does not by itself justify dropping support.
For incompatible transitive pins, re-resolve with `tools/update_locks.py`,
inspect the resulting diff and install in a clean environment with hashes
enabled. Run `python -m pip check` after installing the local packages.
Check the whole matrix before accepting changes to markers or wheels.

`fuzz/requirements.txt` holds the minimal runtime dependencies used for
fuzzing, isolated wheel tests and the release SBOM. Verify new digests
against the publisher's file list, check upstream release notes and test
both the minimum and new versions. Keep fuzz tooling in the pinned image.
The installed wheel and the release wheels must resolve offline after the
runtime lock installs. Run the package build with the hashed build backend
and `python tools/reproducible_build.py --no-isolation` in a fresh environment.

## Documentation

The guides in `docs/guide/`, the reference in `docs/reference/`, and the
README are tested by `tests/contract/test_documentation.py`:

- every `python` code block runs, in order, in one namespace per page;
- a block that needs a cloud account is marked on the line before it with
  `<!-- not-run: reason -->` and is only compiled;
- a block that needs ML-KEM is marked `<!-- requires: post-quantum -->`;
- every link into the repository must resolve, every page must be listed in
  `docs/index.rst`, and README links must be absolute, because PyPI renders
  the README without the repository.

Write plainly: say what the code does and what it guarantees, with numbers
where they help, and nothing the tests do not support. Documents must not
claim an audit, a certification, or production readiness that does not
exist (`tests/contract/test_trust_claims.py`). The examples in `examples/`
run in CI as well.

Build the site with `python -m pip install -e ".[docs]"` and
`python -m sphinx -b html -W --keep-going docs docs/_build/html`; CI fails
on any warning.

## Pull requests

- Branch from `main`, keep each pull request focused, and use
  [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `build:`, `chore:`).
- Every change needs a code-owner review; changes to the envelope format,
  suites, secret handling, or workflows need a security-focused review.
- Add tests that fail without your change. Security fixes need a regression
  test named for the property they protect.
- Changes to `src/cryptography_suite/envelope/` must keep the published
  vectors and the conformance corpus reproducible. A change that alters
  envelope bytes is a format change and needs a specification amendment and
  new vectors.
- Pull requests that touch cryptography, key handling, or parsing include a
  **Threat considerations** section: what an attacker controls, what could
  go wrong, and how the change prevents it.

## Dependencies

Every `pip install` in CI is pinned (RFC-0036 gate 7): it installs a hashed
lock with `--require-hashes`, a wheel, or a package from this repository
with `--no-deps`. `tests/unit/test_dependency_locks.py` fails on any other
form. The locks:

| File | Installs | Written by |
|---|---|---|
| `requirements-dev.txt` | checks, tests, runtime dependency, build backend | `tools/update_locks.py` |
| `requirements-release.txt` | the release checks (twine, the SBOM) | `tools/update_locks.py` |
| `.github/requirements-oldest.txt` | the oldest supported `cryptography` | `tools/update_locks.py` |
| `requirements-build.txt` | the release build | by hand |
| `requirements-docs.txt` | the documentation build | `tools/update_docs_lock.py` |
| `fuzz/requirements.txt` | the fuzzers' runtime dependencies | by hand |

Dependabot raises versions in the locks and their hashes. When an upgrade
needs a package the lock does not have, `--require-hashes` fails; rerun
`python tools/update_locks.py`, which keeps the versions already locked and
adds what is missing. To add a tool, add it to the roots in
`tools/update_locks.py`; to move one version, run it with
`--upgrade-package <name>`. Raising the `cryptography` floor in
`pyproject.toml` needs a rerun too, and the oldest-dependencies job's
version check in `quality-gate.yml`.

## Releases

Releases follow [RFC-0010](docs/v4/rfcs/RFC-0010-release-support-and-assurance.md):

1. Set `cryptography_suite.__version__` and add the matching `CHANGELOG.md`
   entry in a reviewed pull request.
   The provider distributions under `packages/` are released with the
   core at the same version, so bump their versions and their pin on the
   core in the same pull request.
2. Push a tag `v<version>` (PEP 440, for example `v4.0.0a1`). Before the
   first release of a distribution, register a pending trusted publisher
   for it on PyPI: workflow `release.yml`, environment `pypi` for the core
   and `pypi-<provider>` for a provider (for example `pypi-aws-kms`). PyPI
   refuses the files of a distribution it has no publisher for, and holds
   at most three pending publishers at a time: register three, approve
   those environments first, register the rest once their projects exist,
   then approve the remaining environments of the same run.
3. The release workflow verifies the tag, changelog, and full quality gate;
   builds every distribution reproducibly; generates a CycloneDX SBOM; attests build provenance;
   and, after approval of the protected `pypi` and `pypi-<provider>`
   environments (one dialog approves them all), publishes through
   PyPI Trusted Publishing and creates the GitHub release.
4. Releases are immutable once published. For a prerelease, the workflow
   leaves the GitHub release as a draft with its assets attached; review it
   and publish it.

Verify a downloaded artifact with
`gh attestation verify <file> --repo Psychevus/cryptography-suite`.
