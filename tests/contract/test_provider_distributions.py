"""Provider distributions depend inward only (dependency rules 4, 11, 16)."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

from conftest import REPO_ROOT

PACKAGES = sorted((REPO_ROOT / "packages").glob("cryptography-suite-*"))
#: The only parts of the core a provider distribution may import.
ALLOWED_CORE_MODULES = {"cryptography_suite.errors", "cryptography_suite.providers"}
FORBIDDEN_TOKENS = ("getenv", "os.environ", "sys.path", "entry_points", "__path__")


def _sources(package: Path) -> list[Path]:
    return sorted((package / "src").rglob("*.py"))


def test_every_provider_distribution_is_checked() -> None:
    assert [package.name for package in PACKAGES] == [
        "cryptography-suite-aws-kms",
        "cryptography-suite-azure-keyvault",
        "cryptography-suite-gcp-kms",
        "cryptography-suite-hashicorp-vault",
    ]


def test_provider_distributions_import_only_public_provider_contracts() -> None:
    violations: list[str] = []
    for package in PACKAGES:
        for path in _sources(package):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    names = [node.module or ""] if node.level == 0 else []
                elif isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                else:
                    continue
                for name in names:
                    root = name.split(".", 1)[0]
                    if (
                        root == "cryptography_suite"
                        and name not in ALLOWED_CORE_MODULES
                    ):
                        violations.append(f"{path.name}: {name}")
                    # SDKs are the application's to construct (rule 16).
                    if root in {
                        "azure",
                        "boto3",
                        "botocore",
                        "google",
                        "hvac",
                        "requests",
                    }:
                        violations.append(f"{path.name}: {name}")
    assert violations == []


def test_provider_distributions_read_no_ambient_state() -> None:
    violations = [
        f"{path.name}: {token}"
        for package in PACKAGES
        for path in _sources(package)
        for token in FORBIDDEN_TOKENS
        if token in path.read_text(encoding="utf-8")
    ]
    assert violations == []


def test_provider_distributions_pin_the_core_and_ship_types() -> None:
    core = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    for package in PACKAGES:
        project = tomllib.loads(
            (package / "pyproject.toml").read_text(encoding="utf-8")
        )
        metadata = project["project"]
        assert metadata["dependencies"] == ["cryptography-suite==4.0.0.dev0"]
        assert metadata["version"] == "4.0.0.dev0"
        assert metadata["requires-python"] == core["project"]["requires-python"]
        assert "scripts" not in metadata and "entry-points" not in metadata
        module = package.name.replace("-", "_")
        assert project["tool"]["setuptools"]["package-data"] == {module: ["py.typed"]}
        assert (package / "src" / module / "py.typed").is_file()
        assert "not independently audited" in metadata["description"]
