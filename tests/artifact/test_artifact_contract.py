from __future__ import annotations

import email.parser
import tarfile
import tomllib
import zipfile
from pathlib import Path

from conftest import REPO_ROOT, BuiltArtifacts

RUNTIME_FILES = {
    "cryptography_suite/__init__.py",
    "cryptography_suite/_internal/__init__.py",
    "cryptography_suite/_internal/cbor.py",
    "cryptography_suite/_internal/filesystem.py",
    "cryptography_suite/_internal/limits.py",
    "cryptography_suite/_internal/secrets.py",
    "cryptography_suite/_internal/validation.py",
    "cryptography_suite/audit/__init__.py",
    "cryptography_suite/audit/chain.py",
    "cryptography_suite/audit/fanout.py",
    "cryptography_suite/audit/events.py",
    "cryptography_suite/cli/__init__.py",
    "cryptography_suite/cli/__main__.py",
    "cryptography_suite/cli/config.py",
    "cryptography_suite/cli/main.py",
    "cryptography_suite/context.py",
    "cryptography_suite/cose/__init__.py",
    "cryptography_suite/cose/_cbor.py",
    "cryptography_suite/cose/_hpke.py",
    "cryptography_suite/envelope/__init__.py",
    "cryptography_suite/envelope/codec.py",
    "cryptography_suite/envelope/models.py",
    "cryptography_suite/envelope/suites.py",
    "cryptography_suite/errors.py",
    "cryptography_suite/legacy/__init__.py",
    "cryptography_suite/legacy/_adapters.py",
    "cryptography_suite/legacy/_keys.py",
    "cryptography_suite/legacy/formats.py",
    "cryptography_suite/migration.py",
    "cryptography_suite/lifecycle/__init__.py",
    "cryptography_suite/lifecycle/models.py",
    "cryptography_suite/policy.py",
    "cryptography_suite/protector.py",
    "cryptography_suite/providers/__init__.py",
    "cryptography_suite/providers/base.py",
    "cryptography_suite/providers/conformance.py",
    "cryptography_suite/providers/hierarchical.py",
    "cryptography_suite/providers/hpke.py",
    "cryptography_suite/providers/models.py",
    "cryptography_suite/providers/quorum.py",
    "cryptography_suite/providers/retry.py",
    "cryptography_suite/py.typed",
    "cryptography_suite/streaming/__init__.py",
    "cryptography_suite/streaming/atomic.py",
    "cryptography_suite/streaming/files.py",
    "cryptography_suite/streaming/sinks.py",
}

PROHIBITED_PARTS = {
    "/aead",
    "/asymmetric",
    "/codegen",
    "/crypto_backends",
    "/experimental",
    "/fake",
    "/fhe",
    "/handshake",
    "/homomorphic",
    "/hybrid",
    "/keystore",
    "/labs",
    "/mock",
    "/nonce",
    "/otp",
    "/pipeline",
    "/pkcs11",
    "/pqc",
    "/protocols",
    "/symmetric",
    "/templates",
    "/viz",
    "/x509",
    "/zk",
    "crypto_suite/",
    "src/suite/",
    "tests/",
}

EXPECTED_EXTRAS = {"dev", "docs"}
REMOVED_EXTRAS = {
    "async",
    "aws",
    "bls",
    "cli",
    "codegen",
    "fhe",
    "hashing-extra",
    "hsm",
    "kms",
    "legacy",
    "network",
    "pake",
    "pqc",
    "viz",
    "zk",
}


def _wheel_names(wheel: Path) -> set[str]:
    with zipfile.ZipFile(wheel) as archive:
        return set(archive.namelist())


def test_wheel_runtime_is_exact_allowlist(built_artifacts: BuiltArtifacts) -> None:
    names = _wheel_names(built_artifacts.wheel)
    runtime = {name for name in names if name.startswith("cryptography_suite/")}

    assert runtime == RUNTIME_FILES
    assert all(
        prohibited not in name.lower()
        for name in names
        for prohibited in PROHIBITED_PARTS
    )


def test_package_discovery_and_data_are_exact_allowlists() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools = data["tool"]["setuptools"]

    assert setuptools["package-dir"] == {"": "src"}
    assert setuptools["include-package-data"] is False
    assert setuptools["packages"]["find"] == {
        "where": ["src"],
        "include": ["cryptography_suite*"],
        "namespaces": False,
    }
    assert setuptools["package-data"] == {"cryptography_suite": ["py.typed"]}
    # RFC-0009: the only executable is the stable command; no plugin groups.
    assert data["project"]["scripts"] == {
        "cryptosuite": "cryptography_suite.cli.main:main"
    }
    assert "entry-points" not in data["project"]


def test_wheel_metadata_exposes_only_the_stable_command(
    built_artifacts: BuiltArtifacts,
) -> None:
    with zipfile.ZipFile(built_artifacts.wheel) as archive:
        names = archive.namelist()
        entry_points = [name for name in names if name.endswith("entry_points.txt")]
        assert len(entry_points) == 1
        assert archive.read(entry_points[0]).decode("utf-8").split() == [
            "[console_scripts]",
            "cryptosuite",
            "=",
            "cryptography_suite.cli.main:main",
        ]
        metadata_name = next(
            name for name in names if name.endswith(".dist-info/METADATA")
        )
        metadata = email.parser.Parser().parsestr(
            archive.read(metadata_name).decode("utf-8")
        )

    assert metadata["Name"] == "cryptography-suite"
    assert metadata["Version"] == "4.0.0.dev0"
    assert metadata["Summary"] == (
        "Policy-driven envelope encryption for Python: cloud key services, "
        "post-quantum recipients, quorum recovery, and verified streaming "
        "(pre-release; not independently audited)."
    )
    assert metadata["Requires-Python"] == ">=3.11"
    assert set(metadata.get_all("Provides-Extra", [])) == EXPECTED_EXTRAS
    assert set(metadata.get_all("Provides-Extra", [])).isdisjoint(REMOVED_EXTRAS)

    payload = metadata.get_payload()
    assert isinstance(payload, str)
    description = " ".join(payload.lower().split())
    assert "pre-release" in description
    assert "not independently audited" in description
    for obsolete_advertisement in (
        "cryptography_suite.cli",
        "cryptography_suite.experimental",
        "cryptography_suite.keystores",
        "cryptography_suite.pipeline",
        "cryptography-suite file",
        "cryptosuite-fuzz",
        "homomorphic encryption",
        "pkcs#11",
        "zero-knowledge",
    ):
        assert obsolete_advertisement not in description
    # AWS KMS is no longer an obsolete v3 claim: it ships as the separate
    # cryptography-suite-aws-kms distribution (RFC-0016). Post-quantum
    # recipients are real since RFC-0017; the code of the README and of the
    # post-quantum guide is executed by tests/contract/test_documentation.py.
    assert "post-quantum" in description


def test_pyproject_is_the_only_build_and_tool_configuration() -> None:
    for legacy in ("setup.py", "setup.cfg", "tox.ini", ".coveragerc", "mkdocs.yml"):
        assert not (REPO_ROOT / legacy).exists(), legacy

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["requires-python"] == ">=3.11"
    assert data["tool"]["mypy"]["python_version"] == "3.11"
    assert data["tool"]["mypy"]["strict"] is True
    assert "exclude" not in data["tool"]["mypy"]
    assert data["tool"]["coverage"]["report"]["fail_under"] >= 80


def test_sdist_has_only_explicit_source_boundary(
    built_artifacts: BuiltArtifacts,
) -> None:
    with tarfile.open(built_artifacts.sdist) as archive:
        files = {
            name.split("/", 1)[1]
            for member in archive.getmembers()
            if member.isfile()
            for name in [member.name]
        }

    allowed_roots = {
        "LICENSE",
        "MANIFEST.in",
        "PKG-INFO",
        "README.md",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
    }
    unexpected = {
        name
        for name in files
        if name not in allowed_roots
        and not name.startswith("src/cryptography_suite/")
        and not name.startswith("src/cryptography_suite.egg-info/")
    }
    assert unexpected == set()
    assert {
        name.removeprefix("src/")
        for name in files
        if name.startswith("src/cryptography_suite/")
    } == RUNTIME_FILES
    assert all(
        prohibited not in name.lower()
        for name in files
        for prohibited in PROHIBITED_PARTS
    )
