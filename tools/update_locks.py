#!/usr/bin/env python3
"""Write CI's hashed dependency locks (RFC-0036 gate 7).

Every ``pip install`` in CI installs one of these files with
``--require-hashes``, so no package reaches a CI job, a release, or the
fuzzers unless its exact bytes were recorded here first:

``requirements-dev.txt``
    The test, lint, and type-check tooling, plus the package's own runtime
    dependency and its build backend (the packages are then installed with
    ``--no-deps --no-build-isolation``). Locked for Linux, macOS, and Windows
    on CPython 3.11 to 3.15: an entry that only some of them need carries an
    environment marker.
``requirements-release.txt``
    The release checks (twine, the SBOM generator), for Linux CPython 3.13.
``.github/requirements-oldest.txt``
    The oldest ``cryptography`` the package supports (the floor in
    ``pyproject.toml``), for the oldest-dependencies job. It lives outside
    the directories Dependabot updates, which would otherwise raise it.

Versions already in a lock are kept, so Dependabot's upgrades survive a
rerun. A package ``requirements-build.txt`` pins gets exactly that version
in every lock, with ``--upgrade`` too: that file is maintained by hand, and
two locks installed in one job must agree. Anything new resolves to the
newest final release that has a wheel for the environment. Hashes are
PyPI's published SHA-256 digests of every file of the chosen version.

    python tools/update_locks.py                  # rewrite every lock
    python tools/update_locks.py --upgrade        # re-resolve to the newest
    python tools/update_locks.py --upgrade-package pytest
"""

from __future__ import annotations

import argparse
import json
import re
import tomllib
import urllib.request
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from packaging import tags
from packaging.requirements import Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]
PYPI = "https://pypi.org"
PYTHONS = ("3.11", "3.12", "3.13", "3.14", "3.15")
PLATFORMS = ("linux", "darwin", "win32")
# Maintained by hand; every lock uses its versions of the packages it pins.
BUILD_LOCK = ROOT / "requirements-build.txt"

DEV_ROOTS = (
    "bandit",
    "build",
    "coverage",
    "hypothesis",
    "mypy",
    "pip-audit",
    "pre-commit",
    "pytest",
    "pytest-cov",
    "ruff",
    "twine",
    # Drives the AWS KMS provider through the real boto3 client (botocore's
    # serialization, signing, retry handler, and error parsing).
    "boto3",
    # Exercises the Azure provider through the real SDK's local cryptography.
    "azure-keyvault-keys",
    # Checks Cloud KMS requests against the real SDK message types. It needs
    # grpcio wheels, which are not yet confirmed for Python 3.15; the test
    # skips where the SDK is absent.
    'google-cloud-kms; python_version < "3.15"',
    # Drives the Vault provider through the real hvac client over HTTP.
    "hvac",
    # Verifies the OpenTelemetry sink against the real SDK.
    "opentelemetry-sdk",
    # The package's runtime dependency and build backend: CI installs the
    # packages with --no-deps --no-build-isolation.
    "cryptography",
    "setuptools",
    "wheel",
)
RELEASE_ROOTS = ("build", "cyclonedx-bom", "twine")


@dataclass(frozen=True)
class Environment:
    platform: str
    python: str

    @property
    def markers(self) -> dict[str, str]:
        system, machine, os_name = {
            "linux": ("Linux", "x86_64", "posix"),
            "darwin": ("Darwin", "arm64", "posix"),
            "win32": ("Windows", "AMD64", "nt"),
        }[self.platform]
        return {
            "os_name": os_name,
            "sys_platform": self.platform,
            "platform_system": system,
            "platform_machine": machine,
            "platform_release": "",
            "platform_version": "",
            "platform_python_implementation": "CPython",
            "implementation_name": "cpython",
            "implementation_version": f"{self.python}.0",
            "python_version": self.python,
            "python_full_version": f"{self.python}.0",
            "extra": "",
        }

    @property
    def version(self) -> Version:
        return Version(f"{self.python}.0")

    @property
    def tags(self) -> frozenset[tags.Tag]:
        return _tags(self.platform, self.python)


@cache
def _tags(platform: str, python: str) -> frozenset[tags.Tag]:
    major, minor = (int(part) for part in python.split("."))
    if platform == "linux":
        names = [f"manylinux_2_{glibc}_x86_64" for glibc in range(39, 16, -1)]
        names += ["manylinux2014_x86_64", "manylinux2010_x86_64"]
        names += ["manylinux1_x86_64", "linux_x86_64"]
    elif platform == "darwin":
        names = list(tags.mac_platforms((15, 0), "arm64"))
    else:
        names = ["win_amd64"]
    interpreter = f"cp{major}{minor}"
    found = set(tags.cpython_tags((major, minor), platforms=names))
    found.update(tags.compatible_tags((major, minor), interpreter, names))
    return frozenset(found)


@dataclass(frozen=True)
class Release:
    """One file on PyPI."""

    filename: str
    version: Version
    sha256: str
    requires_python: SpecifierSet
    wheel_tags: frozenset[tags.Tag] | None  # None for an sdist


@dataclass
class Lock:
    path: Path
    title: tuple[str, ...]
    roots: tuple[str, ...]
    environments: tuple[Environment, ...]
    forced: dict[str, Version] = field(default_factory=dict)


def _get_json(url: str, accept: str = "application/json") -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"Accept": accept})
    # Always https://pypi.org.
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310  # nosec B310
        document: dict[str, Any] = json.load(response)
        return document


@cache
def releases(name: str) -> tuple[Release, ...]:
    document = _get_json(
        f"{PYPI}/simple/{name}/", "application/vnd.pypi.simple.v1+json"
    )
    found = []
    for item in document["files"]:
        if item.get("yanked"):
            continue
        filename = item["filename"]
        try:
            _, version, _, wheel_tags = parse_wheel_filename(filename)
            parsed: frozenset[tags.Tag] | None = frozenset(wheel_tags)
        except InvalidWheelFilename:
            try:
                _, version = parse_sdist_filename(filename)
            except InvalidSdistFilename:
                continue
            parsed = None
        try:
            requires_python = SpecifierSet(item.get("requires-python") or "")
        except InvalidSpecifier:  # old releases published malformed values
            requires_python = SpecifierSet()
        found.append(
            Release(
                filename, version, item["hashes"]["sha256"], requires_python, parsed
            )
        )
    return tuple(found)


@cache
def requires(name: str, version: Version) -> tuple[Requirement, ...]:
    document = _get_json(f"{PYPI}/pypi/{name}/{version}/json")
    return tuple(Requirement(text) for text in document["info"]["requires_dist"] or ())


def _installable(name: str, version: Version, environment: Environment) -> str | None:
    """'wheel' or 'sdist' if ``version`` installs in ``environment``."""
    kinds = set()
    for release in releases(name):
        if release.version != version:
            continue
        if not release.requires_python.contains(environment.version, prereleases=True):
            continue
        if release.wheel_tags is None:
            kinds.add("sdist")
        elif release.wheel_tags & environment.tags:
            kinds.add("wheel")
    return "wheel" if "wheel" in kinds else ("sdist" if kinds else None)


def _pick(
    name: str,
    specifier: SpecifierSet,
    environment: Environment,
    preferred: Version | None,
) -> Version:
    matching = sorted(
        {
            release.version
            for release in releases(name)
            if specifier.contains(release.version, prereleases=True)
        },
        reverse=True,
    )
    # Like pip: a pre-release only when no final release matches.
    versions = [version for version in matching if not version.is_prerelease]
    versions = versions or matching
    if (
        preferred is not None
        and preferred in versions
        and _installable(name, preferred, environment)
    ):
        return preferred
    for kind in ("wheel", "sdist"):
        for version in versions:
            if _installable(name, version, environment) == kind:
                return version
    raise SystemExit(f"{name}{specifier}: nothing installs on {environment}")


def _applies(
    requirement: Requirement, environment: Environment, extras: Iterable[str]
) -> bool:
    if requirement.marker is None:
        return True
    return any(
        requirement.marker.evaluate({**environment.markers, "extra": extra})
        for extra in ("", *extras)
    )


def resolve(
    roots: Iterable[Requirement],
    environment: Environment,
    preferred: dict[str, Version],
    required: dict[str, Version] | None = None,
) -> dict[str, tuple[Version, set[str]]]:
    """The closure of ``roots`` in ``environment``: name -> (version, parents).

    A package in ``required`` gets exactly that version, or the resolution
    fails; a package in ``preferred`` keeps its version where it fits.
    """
    learned = {
        name: SpecifierSet(f"=={version}") for name, version in (required or {}).items()
    }
    roots = list(roots)
    for _ in range(50):
        chosen: dict[str, Version] = {}
        parents: dict[str, set[str]] = defaultdict(set)
        specifiers: dict[str, SpecifierSet] = defaultdict(SpecifierSet)
        extras: dict[str, set[str]] = defaultdict(set)
        queue = deque(
            ("(root)", requirement)
            for requirement in roots
            if _applies(requirement, environment, ())
        )
        conflict = None
        while queue:
            parent, requirement = queue.popleft()
            name = canonicalize_name(requirement.name)
            parents[name].add(parent)
            specifiers[name] &= requirement.specifier
            new_extras = set(requirement.extras) - extras[name]
            extras[name] |= new_extras
            if name in chosen:
                if not specifiers[name].contains(chosen[name], prereleases=True):
                    conflict = name
                    break
                if not new_extras:
                    continue
                wanted: Iterable[str] = new_extras
            else:
                chosen[name] = _pick(
                    name,
                    specifiers[name] & learned.get(name, SpecifierSet()),
                    environment,
                    preferred.get(name),
                )
                wanted = extras[name]
            for dependency in requires(name, chosen[name]):
                if dependency.marker is not None and not any(
                    dependency.marker.evaluate({**environment.markers, "extra": extra})
                    for extra in ("", *wanted)
                ):
                    continue
                queue.append((name, dependency))
        if conflict is None:
            return {name: (chosen[name], parents[name]) for name in chosen}
        learned[conflict] = learned.get(conflict, SpecifierSet()) & specifiers[conflict]
    raise SystemExit(f"no consistent versions in {environment}")


def _python_clause(pythons: set[str], every: tuple[str, ...]) -> str | None:
    if set(every) <= pythons:
        return None
    ordered = [python for python in every if python in pythons]
    start, end = every.index(ordered[0]), every.index(ordered[-1])
    if every[start : end + 1] == tuple(ordered):
        after = f"3.{int(ordered[-1].split('.')[1]) + 1}"
        if start == 0:
            return f'python_version < "{after}"'
        if end == len(every) - 1:
            return f'python_version >= "{ordered[0]}"'
        return f'python_version >= "{ordered[0]}" and python_version < "{after}"'
    return " or ".join(f'python_version == "{python}"' for python in ordered)


def marker(found: set[Environment], every: tuple[Environment, ...]) -> str | None:
    """The shortest marker this tool knows that selects exactly ``found``."""
    if set(every) <= found:
        return None
    platforms = tuple(dict.fromkeys(environment.platform for environment in every))
    pythons = tuple(dict.fromkeys(environment.python for environment in every))
    by_platform = {
        platform: {e.python for e in found if e.platform == platform}
        for platform in platforms
    }
    present = [platform for platform in platforms if by_platform[platform]]
    shared = {frozenset(by_platform[platform]) for platform in present}

    def platform_clause(names: list[str]) -> str | None:
        if len(names) == len(platforms):
            return None
        return " or ".join(f'sys_platform == "{name}"' for name in names)

    def join(first: str | None, second: str | None) -> str:
        parts = [part for part in (first, second) if part]
        if len(parts) == 1:
            return parts[0]
        return " and ".join(f"({part})" if " or " in part else part for part in parts)

    if len(shared) == 1:
        return join(
            platform_clause(present), _python_clause(set(next(iter(shared))), pythons)
        )
    clauses = (
        join(
            platform_clause([platform]), _python_clause(by_platform[platform], pythons)
        )
        for platform in present
    )
    return " or ".join(f"({clause})" for clause in clauses)


def _pins(path: Path) -> dict[str, Version]:
    if not path.exists():
        return {}
    found: dict[str, Version] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)", line)
        if match:
            found.setdefault(canonicalize_name(match.group(1)), Version(match.group(2)))
    return found


def _floor() -> Version:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    for text in document["project"]["dependencies"]:
        requirement = Requirement(text)
        if canonicalize_name(requirement.name) == "cryptography":
            for specifier in requirement.specifier:
                if specifier.operator == ">=":
                    return Version(specifier.version)
    raise SystemExit("pyproject.toml declares no cryptography floor")


def locks() -> list[Lock]:
    every = tuple(
        Environment(platform, python) for platform in PLATFORMS for python in PYTHONS
    )
    return [
        Lock(
            ROOT / "requirements-dev.txt",
            (
                "CI's developer tooling, the package's runtime dependency, and its",
                "build backend, locked with hashes for Linux, macOS, and Windows on",
                "CPython 3.11 to 3.15. Install it, then the packages without their",
                "dependencies:",
                "",
                "  python -m pip install --require-hashes --only-binary :all: \\",
                "      -r requirements-dev.txt",
                "  python -m pip install --no-deps --no-build-isolation -e . \\",
                "      -e packages/cryptography-suite-aws-kms ...",
            ),
            DEV_ROOTS,
            every,
        ),
        Lock(
            ROOT / "requirements-release.txt",
            (
                "The release pipeline's check tooling, which runs after the",
                "distributions are built and their digests recorded, and cannot",
                "change them (see .github/workflows/release.yml). The build itself",
                "uses only requirements-build.txt. Locked for Linux CPython 3.13:",
                "",
                "  python -m pip install --require-hashes --only-binary :all: \\",
                "      -r requirements-release.txt",
            ),
            RELEASE_ROOTS,
            (Environment("linux", "3.13"),),
        ),
        Lock(
            ROOT / ".github" / "requirements-oldest.txt",
            (
                "The oldest cryptography the package supports (the floor in",
                "pyproject.toml), for the quality gate's oldest-dependencies job on",
                "Linux CPython 3.11. Installed after requirements-dev.txt:",
                "",
                "  python -m pip install --require-hashes --only-binary :all: \\",
                "      -r .github/requirements-oldest.txt",
            ),
            ("cryptography",),
            (Environment("linux", "3.11"),),
            {"cryptography": _floor()},
        ),
    ]


def render(
    lock: Lock, resolved: dict[Environment, dict[str, tuple[Version, set[str]]]]
) -> str:
    found: dict[tuple[str, Version], set[Environment]] = defaultdict(set)
    via: dict[tuple[str, Version], set[str]] = defaultdict(set)
    for environment, closure in resolved.items():
        for name, (version, parents) in closure.items():
            found[(name, version)].add(environment)
            via[(name, version)] |= parents
    lines = [f"# {line}".rstrip() for line in lock.title]
    lines += [
        "#",
        "# Generated by tools/update_locks.py; change the roots there. Dependabot",
        "# may raise versions here; rerun the tool if an upgrade needs a new",
        "# dependency. Hashes are PyPI's SHA-256 digests of every file.",
    ]
    for name, version in sorted(found):
        selector = marker(found[(name, version)], lock.environments)
        digests = sorted(
            {release.sha256 for release in releases(name) if release.version == version}
        )
        lines.append(
            f"{name}=={version}" + (f" ; {selector}" if selector else "") + " \\"
        )
        lines.extend(
            f"    --hash=sha256:{digest}" + (" \\" if index < len(digests) - 1 else "")
            for index, digest in enumerate(digests)
        )
        lines.append(f"    # via {', '.join(sorted(via[(name, version)]))}")
    return "\n".join(lines) + "\n"


def _report(
    lock: Lock, resolved: dict[Environment, dict[str, tuple[Version, set[str]]]]
) -> Iterator[str]:
    for environment, closure in resolved.items():
        for name, (version, _) in sorted(closure.items()):
            if _installable(name, version, environment) != "wheel":
                where = f"{lock.path.name}: {name}=={version}"
                yield f"  {where}: no wheel for {environment}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--upgrade", action="store_true")
    parser.add_argument("--upgrade-package", action="append", default=[])
    arguments = parser.parse_args(argv)
    upgrade = {canonicalize_name(name) for name in arguments.upgrade_package}
    written: dict[str, Version] = {}
    for lock in locks():
        # Keep this lock's versions, and agree with the locks written before
        # it, so that installing two of them in one job changes nothing the
        # first installed. requirements-build.txt is maintained by hand and
        # wins over both, with --upgrade too.
        preferred: dict[str, Version] = {}
        if not arguments.upgrade:
            preferred.update(written)
            preferred.update(_pins(lock.path))
        for name in upgrade:
            preferred.pop(name, None)
        required = _pins(BUILD_LOCK)
        roots = []
        for text in lock.roots:
            requirement = Requirement(text)
            name = canonicalize_name(requirement.name)
            if name in lock.forced:
                requirement = Requirement(
                    f"{text.split(';')[0].strip()}=={lock.forced[name]}"
                    + (f"; {requirement.marker}" if requirement.marker else "")
                )
            roots.append(requirement)
        resolved = {
            environment: resolve(roots, environment, preferred, required)
            for environment in lock.environments
        }
        lock.path.write_text(render(lock, resolved), encoding="utf-8", newline="\n")
        for closure in resolved.values():
            written.update((name, version) for name, (version, _) in closure.items())
        print(f"Wrote {lock.path.relative_to(ROOT).as_posix()}.")
        for line in _report(lock, resolved):
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
