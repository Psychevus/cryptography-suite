"""Every Python dependency CI installs is pinned by hash (RFC-0036 gate 7).

``tools/update_locks.py`` writes the locks from PyPI; these checks need no
network. They keep the locks complete and consistent with each other, and
keep every ``pip install`` in CI in a form OpenSSF Scorecard counts as
pinned: ``--require-hashes``, wheels, or local packages with ``--no-deps``.
"""

from __future__ import annotations

import importlib
import re
import runpy
import tomllib
from pathlib import Path
from typing import Any

import pytest
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.tags import Tag
from packaging.utils import canonicalize_name
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[2]
TOOL: dict[str, Any] = runpy.run_path(str(ROOT / "tools" / "update_locks.py"))
LOCKS = {
    "requirements-dev.txt": TOOL["DEV_ROOTS"],
    "requirements-release.txt": TOOL["RELEASE_ROOTS"],
    ".github/requirements-oldest.txt": ("cryptography",),
    ".github/requirements-macos-intel.txt": (),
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


def test_minimal_runtime_lock_satisfies_the_distribution() -> None:
    pins = _pins(Path("fuzz/requirements.txt"))
    assert set(pins) == {"cryptography", "cffi", "pycparser"}
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    for dependency in project["project"]["dependencies"]:
        requirement = Requirement(dependency)
        assert pins[canonicalize_name(requirement.name)] in requirement.specifier


def test_intel_build_inputs_track_the_minimal_runtime() -> None:
    intel = _entries(ROOT / ".github/requirements-macos-intel.txt")
    runtime = dict(_entries(ROOT / "fuzz/requirements.txt"))
    assert {req.name for req, _ in intel} == {"maturin", "cffi", "pycparser"}
    for requirement, hashes in intel:
        if requirement.name == "maturin":
            assert next(iter(requirement.specifier)).version in SpecifierSet(
                ">=1.14.1,<2"
            )
        else:
            assert set(hashes) <= set(runtime[requirement])


def test_major_updates_and_fuzz_locks_are_reviewed_separately() -> None:
    yaml: Any = importlib.import_module("yaml")
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text("utf-8"))
    jobs = {
        entry["directory"]: entry
        for entry in config["updates"]
        if entry["package-ecosystem"] == "pip"
    }
    assert "fuzz/**" in jobs["/"]["exclude-paths"]
    assert "fuzzing" in jobs["/fuzz"]["groups"]
    assert set(jobs["/"]["groups"]["tooling"]["update-types"]) == {"patch", "minor"}


def test_fuzz_workflow_covers_every_pull_request_and_a_schedule() -> None:
    yaml: Any = importlib.import_module("yaml")
    # Keep the trigger key "on" a string even with YAML 1.1 parsers.
    config = yaml.load(
        (ROOT / ".github/workflows/fuzzing.yml").read_text("utf-8"),
        Loader=yaml.BaseLoader,
    )
    assert config["on"]["pull_request"] in ("", {})
    assert config["on"]["schedule"][0]["cron"]
    assert config["jobs"]["pull-request"]["if"] == "github.event_name == 'pull_request'"


def test_clusterfuzzlite_uses_the_same_immutable_images_on_both_events() -> None:
    yaml: Any = importlib.import_module("yaml")
    config = yaml.load(
        (ROOT / ".github/workflows/fuzzing.yml").read_text("utf-8"),
        Loader=yaml.BaseLoader,
    )
    assert ".github/workflows/fuzzing.yml" in config["on"]["push"]["paths"]
    jobs = config["jobs"]
    assert jobs["batch"]["if"] == "github.event_name != 'pull_request'"
    for role, seconds, mode in (
        ("pull-request", "600", "code-change"),
        ("batch", "3600", "batch"),
    ):
        job = jobs[role]
        assert job["permissions"] == {"actions": "read", "contents": "read"}
        build, run = job["steps"]
        for action, step in (("build", build), ("run", run)):
            image = f"docker://gcr.io/oss-fuzz-base/clusterfuzzlite-{action}-fuzzers"
            assert re.fullmatch(
                re.escape(image) + r"@sha256:[0-9a-f]{64}", step["uses"]
            )
            assert "continue-on-error" not in step
            env = step["env"]
            assert env["CFL_PLATFORM"] == "github"
            assert env["GITHUB_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
            assert env["LANGUAGE"] == "python"
            assert env["SANITIZER"] == "address"
            assert env["DRY_RUN"] == "false"
        assert build["env"]["UPLOAD_BUILD"] == str(role == "batch").lower()
        assert build["env"]["BAD_BUILD_CHECK"] == "true"
        assert run["env"]["MODE"] == mode
        assert run["env"]["FUZZ_SECONDS"] == seconds
    for idx in (0, 1):
        assert (
            jobs["batch"]["steps"][idx]["uses"]
            == jobs["pull-request"]["steps"][idx]["uses"]
        )


def test_both_release_consumers_verify_the_recorded_sbom() -> None:
    yaml: Any = importlib.import_module("yaml")
    jobs = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text("utf-8"))[
        "jobs"
    ]
    assert jobs["check"]["outputs"]["sbom"] == "${{ steps.sbom.outputs.digest }}"
    record = next(s for s in jobs["check"]["steps"] if s.get("id") == "sbom")
    assert "sha256sum dist/sbom.cdx.json" in record["run"]
    for name in ("attest", "github-release"):
        assert "check" in jobs[name]["needs"]
        steps = jobs[name]["steps"]
        before_use = steps[-2]
        assert before_use["env"]["SBOM_SHA256"] == "${{ needs.check.outputs.sbom }}"
        assert "sha256sum --check --strict" in before_use["run"]
        assert "dist/sbom.cdx.json" in before_use["run"]


def _commands() -> list[tuple[str, str]]:
    """Every shell line CI runs: the workflows' steps and the fuzzers' build.

    The workflows are parsed as YAML, as GitHub parses them, so a folded
    command counts as one line and a workflow GitHub would reject (a plain
    scalar holding ``: ``, such as ``--only-binary :all: -r``) fails here.
    """
    yaml: Any = importlib.import_module("yaml")
    found = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                found += [
                    (path.name, line) for line in step.get("run", "").splitlines()
                ]
    build = ROOT / ".clusterfuzzlite" / "build.sh"
    found += [
        (build.name, line) for line in build.read_text(encoding="utf-8").splitlines()
    ]
    return [
        (name, line.strip())
        for name, line in found
        if not line.lstrip().startswith("#")
    ]


def _pip_installs() -> list[tuple[str, str]]:
    return [(name, line) for name, line in _commands() if "pip install" in line]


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


def _index(monkeypatch: pytest.MonkeyPatch, packages: dict[str, Any]) -> None:
    """Serve ``packages`` ({name: {version: [requirement, ...]}}) as PyPI."""
    release, wheel = TOOL["Release"], frozenset({Tag("py3", "none", "any")})
    files = {
        name: tuple(
            release(
                f"{name}-{v}-py3-none-any.whl",
                Version(v),
                "0" * 64,
                SpecifierSet(),
                wheel,
            )
            for v in versions
        )
        for name, versions in packages.items()
    }
    names = TOOL["resolve"].__globals__  # runpy returns a copy; patch the real one
    monkeypatch.setitem(names, "releases", lambda name: files[name])
    monkeypatch.setitem(
        names,
        "requires",
        lambda name, version: tuple(map(Requirement, packages[name][str(version)])),
    )


def test_the_build_lock_wins_over_the_lock_s_own_pins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A shared dependency moved in requirements-build.txt must move in every
    # lock on the next run, even when the lock still holds the old version.
    _index(
        monkeypatch,
        {
            "tool": {"1.0": ["packaging>=1"]},
            "packaging": {"1.0": [], "2.0": [], "3.0": []},
        },
    )
    linux = TOOL["Environment"]("linux", "3.13")
    resolved = TOOL["resolve"](
        [Requirement("tool")],
        linux,
        {"packaging": Version("1.0")},
        {"packaging": Version("2.0")},
    )
    assert resolved["packaging"][0] == Version("2.0")
    # Without a build pin, the lock's own version is kept, not the newest.
    kept = TOOL["resolve"]([Requirement("tool")], linux, {"packaging": Version("1.0")})
    assert kept["packaging"][0] == Version("1.0")
    # A build pin nothing else allows is an error, not a silent other version.
    with pytest.raises(SystemExit, match="packaging"):
        TOOL["resolve"](
            [Requirement("tool"), Requirement("packaging<2")],
            linux,
            {},
            {"packaging": Version("2.0")},
        )


def test_conflicting_grouped_update_keeps_a_compatible_dateutil(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 224 preferred 4.0.0, incompatible with botocore's <3 constraint.
    _index(
        monkeypatch,
        {
            "botocore": {"1.44.18": ["python-dateutil>=2.1,<3"]},
            "python-dateutil": {"2.9.0.post0": [], "4.0.0": []},
        },
    )
    solved = TOOL["resolve"](
        [Requirement("python-dateutil"), Requirement("botocore")],
        TOOL["Environment"]("linux", "3.13"),
        {"python-dateutil": Version("4.0.0")},
    )
    assert solved["python-dateutil"][0] == Version("2.9.0.post0")
