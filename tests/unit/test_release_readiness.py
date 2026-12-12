"""Regression cases for the evidence and time barriers in RFC-0036."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from packaging.version import Version

from tools import release_readiness as gate

STABLE = Version("4.0.0")
RC2 = Version("4.0.0rc2")
RC3 = Version("4.0.0rc3")
END = datetime(2027, 1, 30, 6, 15, 49, tzinfo=UTC)
REPORT = gate.REPORT.read_text("utf-8")
CLOCK = "| 2026-12-01T06:15:49Z | " + gate.RC1 + " | [RC1](" + gate.ANNOUNCEMENT + ") |"
RESTART = (
    "| 2027-01-03T11:23:02Z | " + "b" * 40 + " | [Restart](https://a.example/rc2) |"
)
LINKS = " ".join(f"[Venue {n}](https://v{n}.example/call)" for n in range(3))


def _ready() -> str:
    table = "\n## Review clock\n\n| A | B | C |\n| --- | --- | --- |\n" + CLOCK
    table += (
        "\n## Stable release gates (RFC-0036)\n\n| A | B | C |\n| --- | --- | --- |\n"
    )
    for key in gate.GATES:
        record = LINKS if key == "1" else f"[Evidence](https://x.example/{key})"
        table += f"| {key}. Gate | Met | {record} |\n"
    return table


def test_actual_report_has_complete_shape_and_preserves_rc1() -> None:
    assert len(gate.GATES) == 23
    assert gate.review_window(REPORT)[0] >= END
    assert gate.gate_issues(REPORT, STABLE, gate.START)[0].startswith("review clock")
    assert gate.required(Version("4.0.0rc1")) == ()
    assert gate.required(Version("4.0")) == gate.GATES
    assert gate.required(Version("4.0.1")) == ()


def test_review_boundaries_and_stages() -> None:
    report = _ready()
    before = END - timedelta(seconds=1)
    assert not gate.gate_issues(report, RC2, before)
    assert gate.gate_issues(report, RC3, before)
    assert gate.gate_issues(report, STABLE, before)
    assert not gate.gate_issues(report, STABLE, END)
    assert not gate.gate_issues(report, RC3, END)
    restarted = report.replace(CLOCK, CLOCK + "\n" + RESTART)
    assert gate.review_window(restarted) == (
        datetime(2027, 3, 4, 11, 23, 2, tzinfo=UTC),
        "b" * 40,
    )
    assert gate.gate_issues(restarted, STABLE, END)
    for invalid in (
        report.replace("2026-12-01", "2026-10-01"),
        report.replace(gate.RC1, "b" * 40),
        report.replace(gate.ANNOUNCEMENT, "https://unrelated.example/tag"),
        restarted.replace("2027-01-03", "2026-01-01"),
        restarted.replace("11:23:02Z", "11:23:02"),
    ):
        with pytest.raises(ValueError):
            gate.review_window(invalid)


def test_every_missing_gate_blocks_its_own_stage() -> None:
    for key in gate.GATES:
        row = f"| {key}. Gate | Met |"
        for state in ("External", "Open", "Partial", ""):
            report = _ready().replace(row, f"| {key}. Gate | {state} |")
            assert gate.gate_issues(report, STABLE, END)
            for target in (RC2, RC3):
                assert bool(gate.gate_issues(report, target, END)) == (
                    key in gate.required(target)
                )
    assert gate.gate_issues(
        _ready().replace("[Evidence](https://x.example/3)", ""), STABLE, END
    )


def test_no_missing_or_duplicate_rows_or_placeholders() -> None:
    report = _ready()
    for broken in (
        report.replace("| 1. Gate", "| 2. Gate"),
        report + report,
        "no table",
    ):
        with pytest.raises(ValueError):
            gate.gate_issues(broken, STABLE, END)
    for links in (
        "will add later",
        LINKS.replace("v1.example", "v2.example"),
        LINKS.replace("Venue 0", "Venue 1"),
        LINKS.replace("https:", "http:"),
        LINKS.replace("v2.example/call", "v1.example/call/#copy"),
    ):
        assert gate.gate_issues(report.replace(LINKS, links), STABLE, END)
    for row in ("2", "5", "6"):
        assert gate.gate_issues(
            report.replace(f"[Evidence](https://x.example/{row})", "pending"),
            STABLE,
            END,
        )


def _runs() -> list[dict[str, Any]]:
    return [
        dict(
            id=i,
            head_sha="abc",
            head_branch="main",
            event="push",
            path=f".github/workflows/{name}.yml",
            status="completed",
            conclusion="success",
        )
        for i, name in enumerate(gate.MAIN_CHECKS)
    ]


def test_exact_main_push_checks_only() -> None:
    runs = _runs()
    assert not gate.main_failures(runs, "abc")
    assert gate.main_failures(runs, "different")
    for field, value in (
        ("head_branch", "feature"),
        ("event", "pull_request"),
        ("status", "in_progress"),
        ("conclusion", "skipped"),
        ("conclusion", "cancelled"),
        ("conclusion", "failure"),
    ):
        assert gate.main_failures([*runs[:-1], {**runs[-1], field: value}], "abc")
    stale = {**runs[0], "id": 1000, "conclusion": "failure"}
    assert gate.main_failures([stale, *runs], "abc")


def test_workflow_does_not_count_time_spent_waiting_to_retry(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GITHUB_RUN_ID", "7")
    monkeypatch.setenv("GITHUB_SHA", "abc")
    monkeypatch.setattr(sys, "argv", ["preflight", "--workflow"])
    with (
        patch.object(
            gate,
            "github",
            side_effect=[
                {"created_at": gate.START.isoformat()},
                {"workflow_runs": _runs()},
            ],
        ),
        patch.object(subprocess, "run"),
        patch.object(
            subprocess,
            "check_output",
            return_value="tests/contract/snapshots/public-surface.txt",
        ),
    ):
        assert gate.main() == 1
    output = json.loads(capsys.readouterr().out)
    assert output["checked_at"] == gate.START.isoformat()
    assert "review clock" in output["blocking"][0]
    assert "frozen surface" in output["blocking"][-1]


def test_gate_runs_before_build_with_read_only_permissions() -> None:
    yaml: Any = importlib.import_module("yaml")
    jobs = yaml.safe_load(
        (gate.ROOT / ".github/workflows/release.yml").read_text("utf-8")
    )["jobs"]
    verify = jobs["verify"]
    assert verify["permissions"] == {"contents": "read", "actions": "read"}
    assert jobs["build"]["needs"] == "verify"
    checks = [
        s for s in verify["steps"] if "tools.release_readiness" in s.get("run", "")
    ]
    assert len(checks) == 1
    assert checks[0]["env"]["VERSION"] == "${{ steps.version.outputs.version }}"
    assert (
        checks[0]["run"]
        == 'python -m tools.release_readiness --target "$VERSION" --workflow'
    )
    assert "continue-on-error" not in checks[0]
    assert "if" not in checks[0]
