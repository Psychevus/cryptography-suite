"""The hosted matrix exercises identical wheel bytes on each supported tuple."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from tools import check_installed_wheels as probe


def _wheels(root: Path) -> list[Path]:
    paths = []
    for name in probe.MODULES:
        path = root / f"{name}-4.0.0rc2-py3-none-any.whl"
        path.write_bytes(name.encode())
        paths.append(path)
    return paths


def test_reject_incomplete_or_inconsistent_build(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="core"):
        probe.inventory(tmp_path)
    wheels = _wheels(tmp_path)
    release, files = probe.inventory(tmp_path)
    assert release == "4.0.0rc2"
    assert len(files) == 6
    wheels[-1].rename(tmp_path / wheels[-1].name.replace("rc2", "rc1"))
    with pytest.raises(ValueError, match="matching"):
        probe.inventory(tmp_path)
    _wheels(tmp_path)
    with pytest.raises(ValueError, match="matching"):
        probe.inventory(tmp_path)


def test_wrong_or_missing_digest_stops_before_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheels = _wheels(tmp_path)
    _, files = probe.inventory(tmp_path)
    args = ["check", "verify", "--directory", str(tmp_path)]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="digest mismatch"):
        probe.main()
    args.extend(["--expected", probe.fingerprint(files)])
    probe.main()
    wheels[1].write_bytes(b"changed")
    with pytest.raises(SystemExit, match="digest mismatch"):
        probe.main()


def test_refuse_wrong_host_before_smoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _wheels(tmp_path)
    _, files = probe.inventory(tmp_path)
    monkeypatch.setattr(probe, "host", lambda: "windows-11-x64")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "check",
            "smoke",
            "--directory",
            str(tmp_path),
            "--expected",
            probe.fingerprint(files),
            "--target",
            "windows-2025-x64",
            "--python",
            f"{sys.version_info.major}.{sys.version_info.minor}",
        ],
    )
    with pytest.raises(SystemExit, match="platform"):
        probe.main()


def test_hosted_matrix_covers_fifteen_distinct_tuples() -> None:
    yaml: Any = importlib.import_module("yaml")
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/build.yml").read_text("utf-8"))
    installed = workflow["jobs"]["installed"]
    matrix = installed["strategy"]["matrix"]
    assert matrix["python"] == ["3.12", "3.13", "3.14"]
    assert {p["target"] for p in matrix["platform"]} == {
        "ubuntu-24.04-x64",
        "ubuntu-24.04-arm64",
        "macos-14plus-arm64",
        "macos-14plus-x64",
        "windows-2025-x64",
    }
    assert len(matrix["platform"]) == 5
    assert tuple(matrix["python"]) == probe.MINORS
    assert {p["target"] for p in matrix["platform"]} | {"windows-11-x64"} == set(
        probe.TARGETS
    )
    assert installed["needs"] == "build"
    commands = "\n".join(step.get("run", "") for step in installed["steps"])
    assert commands.index(" verify --expected") < commands.index("pip install")
    assert "--no-deps --no-index dist/*.whl" in commands
    assert "python -I tools/check_installed_wheels.py smoke" in commands
    intel = [s for s in installed["steps"] if ".pyca-build" in s.get("run", "")]
    assert len(intel) == 1
    assert intel[0]["if"] == "matrix.platform.target == 'macos-14plus-x64'"
    assert "pip wheel --no-cache-dir --require-hashes --no-build-isolation" in commands
    assert "--no-binary cryptography -r fuzz/requirements.txt" in commands
    assert "pip install --no-deps --no-index .runtime/*.whl" in commands
    assert "--target" in commands and "--python" in commands
    assert "continue-on-error" not in installed
    assert all("continue-on-error" not in step for step in installed["steps"])


def test_matrix_requires_one_success_per_tuple_on_identical_bytes(
    tmp_path: Path,
) -> None:
    _wheels(tmp_path)
    release, files = probe.inventory(tmp_path)
    for target in probe.TARGETS:
        for minor in probe.MINORS:
            directory = tmp_path / f"{target}-{minor}"
            directory.mkdir()
            report = dict(
                target=target,
                python=f"{minor}.1",
                os="test",
                cryptography="test",
                openssl="test",
                version=release,
                digests=files,
                installed_wheel_checks="passed",
            )
            (directory / "wheel-test.json").write_text(json.dumps(report), "utf-8")
    probe.check_matrix(tmp_path, release, files)
    path = tmp_path / "windows-11-x64-3.13" / "wheel-test.json"
    original = json.loads(path.read_text("utf-8"))
    for key, value in (
        ("digests", {**files, next(iter(files)): "wrong"}),
        ("installed_wheel_checks", "failed"),
        ("version", "4.0.0"),
        ("target", "windows-2025-x64"),
        ("python", "3.13"),
        ("openssl", ""),
    ):
        path.write_text(json.dumps({**original, key: value}), "utf-8")
        with pytest.raises(ValueError):
            probe.check_matrix(tmp_path, release, files)
    path.rename(path.with_suffix(".missing"))
    with pytest.raises(ValueError, match="missing"):
        probe.check_matrix(tmp_path, release, files)
