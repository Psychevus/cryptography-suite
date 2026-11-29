# Contributing

Thank you for helping build `cryptography-suite`. The project is a small,
policy-driven envelope-encryption SDK; its design contracts are the
[v4 RFCs](docs/v4/rfcs/) and the
[envelope specification](docs/v4/spec/envelope-format.md). Changes that alter
a contract need an RFC amendment first.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r requirements-dev.txt
python -m pip install -e . -e packages/cryptography-suite-aws-kms -e packages/cryptography-suite-gcp-kms -e packages/cryptography-suite-azure-keyvault -e packages/cryptography-suite-hashicorp-vault -e packages/cryptography-suite-opentelemetry
pre-commit install
```

Python 3.11 or newer is required.

## Checks (identical to CI)

```bash
python -m ruff check src tests tools packages
python -m ruff format --check src tests tools packages
python -m mypy src/cryptography_suite packages/cryptography-suite-aws-kms/src packages/cryptography-suite-gcp-kms/src packages/cryptography-suite-azure-keyvault/src packages/cryptography-suite-hashicorp-vault/src packages/cryptography-suite-opentelemetry/src tests tools
python -m bandit -q -r src/cryptography_suite packages
python -m pip_audit -r requirements.txt --strict
python tools/generate_envelope_vectors.py --check
python -m pytest --cov=cryptography_suite --cov-branch --cov-config=pyproject.toml --cov-fail-under=0
```

CI runs these on every pull request, the full suite on Python 3.11–3.14, and
the suite again on Linux, Windows, and macOS. Every check is required; none
is limited to changed files, and no rule is suppressed globally.

## Coverage is 100%, always

Line **and** branch coverage of src/cryptography_suite must stay at 100%.
The Platform Matrix workflow combines the coverage data of the Linux, macOS,
and Windows jobs and fails below 100%, because each operating system executes
only its own half of _internal/filesystem.py; a run on one machine therefore
reports less than 100% (hence --cov-fail-under=0 locally). Every pull
request adds the tests that keep the combined figure at 100%:

- cover failure paths with real fault injection (monkeypatched os calls on
  POSIX, Win32 API calls on Windows, misbehaving providers, crafted
  envelopes) rather than excluding them;
- delete code that cannot run instead of hiding it;
- pragma: no cover is not used. The only exclusion is the body of Protocol
  classes, which are typing declarations and never execute.

## Pull requests

- Branch from `main`, keep each pull request focused, and use
  [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `build:`, `chore:`).
- Every change needs a code-owner review; changes to the envelope format,
  suites, secret handling, or workflows need a security-focused review.
- Add tests that fail without your change. Security fixes need a regression
  test named for the property they protect.
- Changes to `src/cryptography_suite/envelope/` must keep the published
  vectors reproducible (`tools/generate_envelope_vectors.py --check`). A
  change that alters envelope bytes is a format change and needs a spec
  amendment and new vectors.
- Pull requests that touch cryptography, key handling, or parsing include a
  **Threat considerations** section: what an attacker controls, what could
  go wrong, and how the change prevents it.

## Releases

Releases follow [RFC-0010](docs/v4/rfcs/RFC-0010-release-support-and-assurance.md):

1. Set `cryptography_suite.__version__` and add the matching `CHANGELOG.md`
   entry in a reviewed pull request.
2. Push a tag `v<version>` (PEP 440, for example `v4.0.0a1`).
3. The release workflow verifies the tag, changelog, and full quality gate;
   builds reproducibly; generates a CycloneDX SBOM; attests build provenance;
   and, after approval of the protected `pypi` environment, publishes through
   PyPI Trusted Publishing and creates the GitHub release.

Verify a downloaded artifact with
`gh attestation verify <file> --repo Psychevus/cryptography-suite`.
