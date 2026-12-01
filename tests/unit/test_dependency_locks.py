"""Every Python dependency CI installs is pinned by hash (RFC-0036 gate 7).

``tools/update_locks.py`` writes the locks from PyPI; these checks need no
network. They keep the locks complete and consistent with each other, and
keep every ``pip install`` in CI in a form OpenSSF Scorecard counts as
pinned: ``--require-hashes``, wheels, or local packages with ``--no-deps``.
"""

from __future__ import annotations

import re
import runpy
import tomllib
from pathlib import Path
from typing import Any

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[2]
TOOL: dict[str, Any] = runpy.run_path(str(ROOT / "tools" / "update_locks.py"))
LOCKS = {
    "requirements-dev.txt": TOOL["DEV_ROOTS"],
    "requirements-release.txt": TOOL["RELEASE_ROOTS"],
    ".github/requirements-oldest.txt": ("cryptography",),
    "requirements-build.txt": (),
    "requirements-docs.txt": (),
    "fuzz/requirements.txt": (),
}
SHA256 = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")


def _entries(path: Path) -> list[tuple[Requirement, list[str]]]:
    """Each requirement of a hashed lock with its hashes."""
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    entries = []
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        requirement, *options = line.split(" --hash=")
        entries.append(
            (
                Requirement(requirement),
                [f"--hash={option.strip()}" for option in options],
            )
        )
    return entries


def _pins(path: Path) -> dict[str, str]:
    return {
        canonicalize_name(requirement.name): str(
            next(iter(requirement.specifier)).version
        )
        for requirement, _ in _entries(ROOT / path)
    }


@pytest.mark.parametrize("lock", sorted(LOCKS))
def test_every_entry_is_pinned_by_hash(lock: str) -> None:
    entries = _entries(ROOT / lock)
    assert entries
    for requirement, hashes in entries:
        (specifier,) = requirement.specifier
        assert specifier.operator == "==", requirement
        assert hashes and all(SHA256.match(value) for value in hashes), requirement


@pytest.mark.parametrize("lock", ["requirements-dev.txt", "requirements-release.txt"])
def test_the_roots_are_locked(lock: str) -> None:
    pinned = _pins(Path(lock))
    for text in LOCKS[lock]:
        assert canonicalize_name(Requirement(text).name) in pinned, text


@pytest.mark.parametrize("lock", ["requirements-dev.txt", "requirements-release.txt"])
def test_the_locks_agree_with_the_build_lock(lock: str) -> None:
    # Installing two locks in one job must not change what the first put in.
    build, other = _pins(Path("requirements-build.txt")), _pins(Path(lock))
    for name in build.keys() & other.keys():
        assert build[name] == other[name], name


def test_the_oldest_lock_is_the_declared_floor() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    (floor,) = [
        Requirement(text)
        for text in project["project"]["dependencies"]
        if Requirement(text).name == "cryptography"
    ]
    (minimum,) = [spec.version for spec in floor.specifier if spec.operator == ">="]
    assert _pins(Path(".github/requirements-oldest.txt"))["cryptography"] == minimum
    workflow = (ROOT / ".github" / "workflows" / "quality-gate.yml").read_text(
        encoding="utf-8"
    )
    assert f"cryptography.__version__ == '{minimum}'" in workflow


def _pip_installs() -> list[tuple[str, str]]:
    found = []
    sources = [*(ROOT / ".github" / "workflows").glob("*.yml")]
    sources.append(ROOT / ".clusterfuzzlite" / "build.sh")
    for source in sources:
        for line in source.read_text(encoding="utf-8").splitlines():
            if "pip install" in line and not line.lstrip().startswith("#"):
                found.append((source.name, line.strip()))
    return found


def test_ci_installs_only_pinned_packages() -> None:
    installs = _pip_installs()
    assert len(installs) > 10
    for source, command in installs:
        arguments = command.split("pip install", 1)[1].split()
        packages = [argument for argument in arguments if not argument.startswith("-")]
        hashed = "--require-hashes" in arguments
        wheels = bool(packages) and all(name.endswith(".whl") for name in packages)
        local = "--no-deps" in arguments and all(
            arguments[arguments.index(name) - 1] == "-e" for name in packages
        )
        assert hashed or wheels or local, f"{source}: {command}"


def test_markers_select_exactly_the_environments_that_need_a_package() -> None:
    environment, marker = TOOL["Environment"], TOOL["marker"]
    every = tuple(
        environment(platform, python)
        for platform in ("linux", "darwin", "win32")
        for python in ("3.11", "3.12", "3.13", "3.14", "3.15")
    )

    def where(predicate: Any) -> set[Any]:
        return {item for item in every if predicate(item)}

    assert marker(set(every), every) is None
    assert marker(where(lambda e: e.platform == "win32"), every) == (
        'sys_platform == "win32"'
    )
    assert marker(where(lambda e: e.python != "3.15"), every) == (
        'python_version < "3.15"'
    )
    assert marker(where(lambda e: e.python == "3.15"), every) == (
        'python_version >= "3.15"'
    )
    assert marker(where(lambda e: e.python in ("3.12", "3.13")), every) == (
        'python_version >= "3.12" and python_version < "3.14"'
    )
    assert marker(where(lambda e: e.python in ("3.11", "3.13")), every) == (
        'python_version == "3.11" or python_version == "3.13"'
    )
    assert marker(
        where(lambda e: e.platform != "darwin" and e.python == "3.11"), every
    ) == (
        '(sys_platform == "linux" or sys_platform == "win32")'
        ' and python_version < "3.12"'
    )
    mixed = where(
        lambda e: (
            (e.platform == "linux" and e.python == "3.11") or e.platform == "win32"
        )
    )
    text = marker(mixed, every)
    assert text == (
        '(sys_platform == "linux" and python_version < "3.12")'
        ' or (sys_platform == "win32")'
    )
    # Each marker selects exactly its environments.
    for found in (mixed, where(lambda e: e.python in ("3.11", "3.13"))):
        selector = Requirement(f"demo; {marker(found, every)}").marker
        assert selector is not None
        assert {item for item in every if selector.evaluate(item.markers)} == found
