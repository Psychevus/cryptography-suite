"""The benchmark tool keeps working (a quick run, not a measurement)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from conftest import REPO_ROOT


def test_the_quick_benchmark_runs_and_reports_every_scenario(tmp_path: Path) -> None:
    output = tmp_path / "results.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "tools" / "benchmark.py"),
            "--quick",
            "--json",
            str(output),
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=True,
    )
    assert "| Scenario |" in completed.stdout
    report = json.loads(output.read_text(encoding="utf-8"))
    scenarios = [item["scenario"] for item in report["results"]]
    assert any("hierarchical branch key" in name for name in scenarios)
    assert any(name.startswith("COSE-HPKE") for name in scenarios)
    assert all(item["per_operation_ms"] > 0 for item in report["results"])
    assert set(report["environment"]) >= {"python", "cryptography", "openssl"}
