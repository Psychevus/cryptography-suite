"""The release set is the core and every provider distribution, nothing else."""

from __future__ import annotations

import json
import runpy
import sys
from datetime import date
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL: dict[str, Any] = runpy.run_path(str(ROOT / "tools" / "release_lint.py"))
NAMES = [
    "cryptography_suite",
    "cryptography_suite_aws_kms",
    "cryptography_suite_azure_keyvault",
    "cryptography_suite_gcp_kms",
    "cryptography_suite_hashicorp_vault",
    "cryptography_suite_opentelemetry",
]


def _release(dist: Path, names: list[str], version: str = "4.0.0b2") -> None:
    dist.mkdir()
    for name in names:
        (dist / f"{name}-{version}-py3-none-any.whl").write_bytes(b"")
        (dist / f"{name}-{version}.tar.gz").write_bytes(b"")
    components = [
        {"name": name.replace("_", "-"), "version": version} for name in names
    ]
    for line in (ROOT / "fuzz/requirements.txt").read_text("utf-8").splitlines():
        if line and line[0].isalpha():
            name, pin = line.split()[0].split("==")
            components.append({"name": name, "version": pin})
    (dist / "sbom.cdx.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": components})
    )


def _register(path: Path, *expires: str) -> Path:
    lines = [
        "# Risk Register",
        "",
        "## Accepted",
        "",
        "| ID | Expires |",
        "| --- | --- |",
    ]
    lines += [
        f"| RR-{number} | Risk. | Source. | Why. | Control. | Owner | {expiry} |"
        for number, expiry in enumerate(expires, start=1)
    ]
    lines += ["", "## Closed", "", "| RR-9 | Fixed. | 2000-01-01 |", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _lint(
    dist: Path,
    monkeypatch: pytest.MonkeyPatch,
    register: Path | None = None,
    *flags: str,
) -> int:
    # run_path returns a copy of the module globals; patch the real ones.
    monkeypatch.setitem(TOOL["main"].__globals__, "DIST", dist)
    if register is None:
        register = _register(dist.parent / "register.md", "9999-12-31")
    monkeypatch.setitem(TOOL["main"].__globals__, "REGISTER", register)
    argv = ["release_lint", "--expect-version", "4.0.0b2", *flags]
    monkeypatch.setattr(sys, "argv", argv)
    result: int = TOOL["main"]()
    return result


def test_the_full_release_set_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _release(tmp_path / "dist", NAMES)
    assert _lint(tmp_path / "dist", monkeypatch) == 0
    assert _lint(tmp_path / "dist", monkeypatch, None, "--publishing") == 0


def test_a_missing_provider_distribution_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _release(tmp_path / "dist", NAMES[:-1])
    assert _lint(tmp_path / "dist", monkeypatch) == 1
    assert "cryptography_suite_opentelemetry" in capsys.readouterr().err


def test_a_distribution_of_another_version_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _release(tmp_path / "dist", NAMES)
    (tmp_path / "dist" / "cryptography_suite-4.0.0b1.tar.gz").write_bytes(b"")
    assert _lint(tmp_path / "dist", monkeypatch) == 1


def test_a_missing_or_foreign_sbom_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _release(tmp_path / "dist", NAMES)
    sbom = tmp_path / "dist" / "sbom.cdx.json"
    sbom.write_text(json.dumps({"bomFormat": "SPDX"}))
    assert _lint(tmp_path / "dist", monkeypatch) == 1
    sbom.unlink()
    assert _lint(tmp_path / "dist", monkeypatch) == 1


@pytest.mark.parametrize("change", ["absent", "duplicate", "stale", "backend", "json"])
def test_sbom_must_identify_the_release_and_its_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    dist = tmp_path / "dist"
    _release(dist, NAMES)
    path = dist / "sbom.cdx.json"
    doc = json.loads(path.read_text())
    items = doc["components"]
    if change == "absent":
        items.pop(1)
    elif change == "duplicate":
        items.append(items[0])
    elif change == "stale":
        items[0]["version"] = "3.0.0"
    elif change == "backend":
        crypto = next(item for item in items if item["name"] == "cryptography")
        crypto["version"] = "1.0"
    path.write_text("{" if change == "json" else json.dumps(doc))
    assert _lint(dist, monkeypatch) == 1


def test_an_expired_accepted_risk_blocks_publication_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _release(tmp_path / "dist", NAMES)
    register = _register(tmp_path / "register.md", "9999-12-31", "2000-01-01")
    assert _lint(tmp_path / "dist", monkeypatch, register, "--publishing") == 1
    assert "RR-2: accepted until 2000-01-01" in capsys.readouterr().err
    # The rehearsal on every pull request does not check review dates.
    assert _lint(tmp_path / "dist", monkeypatch, register) == 0


def test_an_accepted_risk_without_a_review_date_blocks_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _release(tmp_path / "dist", NAMES)
    register = _register(tmp_path / "register.md", "after 4.0.0")
    assert _lint(tmp_path / "dist", monkeypatch, register, "--publishing") == 1
    assert "RR-1: no review date" in capsys.readouterr().err


def test_a_risk_is_accepted_through_its_review_date(tmp_path: Path) -> None:
    text = _register(tmp_path / "register.md", "2027-06-30").read_text("utf-8")
    assert TOOL["expired_risks"](text, date(2027, 6, 30)) == []
    assert TOOL["expired_risks"](text, date(2027, 7, 1)) == [
        "RR-1: accepted until 2027-06-30; review it"
    ]


def test_closed_risks_have_no_review_date(tmp_path: Path) -> None:
    text = _register(tmp_path / "register.md").read_text("utf-8")
    assert TOOL["register_rows"](text, "Accepted") == []
    assert TOOL["register_rows"](text, "Closed") == [["RR-9", "Fixed.", "2000-01-01"]]
    assert TOOL["expired_risks"](text, date(2100, 1, 1)) == []
