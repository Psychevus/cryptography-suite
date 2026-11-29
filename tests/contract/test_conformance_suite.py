"""The packaged conformance suite (RFC-0029) and its adapters."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
from conftest import REPO_ROOT

TOOL = REPO_ROOT / "tools" / "conformance.py"
CORPUS = REPO_ROOT / "conformance" / "envelope-v4.0-corpus.json"
NODE = shutil.which("node")


def _tool(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *arguments],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=REPO_ROOT,
    )


def test_the_corpus_is_current_and_reproducible() -> None:
    result = _tool("generate", "--check")
    assert result.returncode == 0, result.stderr
    assert "current" in result.stdout


def test_the_corpus_covers_every_kind_of_outcome() -> None:
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert corpus["format"] == "cryptography-suite-conformance/1"
    outcomes = Counter(
        "ok" if case["expected"]["ok"] else case["expected"]["code"]
        for case in corpus["cases"]
    )
    assert outcomes["ok"] >= 40
    for code in (
        "AUTHENTICATION_FAILED",
        "CONTEXT_MISMATCH",
        "FORMAT_INVALID",
        "FORMAT_UNSUPPORTED",
        "TRAILING_DATA",
    ):
        assert outcomes[code] >= 3, outcomes
    assert len({case["id"] for case in corpus["cases"]}) == len(corpus["cases"])


def test_the_reference_implementation_passes() -> None:
    result = _tool("check")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("248/248 cases agree")


def test_the_runner_reports_disagreements(tmp_path: Path) -> None:
    wrong = tmp_path / "wrong_adapter.py"
    wrong.write_text(
        "import json, sys\n"
        "cases = json.load(open(sys.argv[-1], encoding='utf-8'))['cases']\n"
        "print(json.dumps([{'ok': True, 'plaintext_hex': ''} for _ in cases]))\n",
        encoding="utf-8",
    )
    result = _tool("run", "--", sys.executable, str(wrong))
    assert result.returncode == 1
    assert "cases agree" in result.stdout and '"expected"' in result.stdout
    short = tmp_path / "short_adapter.py"
    short.write_text("print('[]')\n", encoding="utf-8")
    result = _tool("run", "--", sys.executable, str(short))
    assert result.returncode == 1
    assert "one outcome per case" in result.stdout
    crash = tmp_path / "crash_adapter.py"
    crash.write_text("raise SystemExit(3)\n", encoding="utf-8")
    assert _tool("run", "--", sys.executable, str(crash)).returncode == 1
    assert _tool("generate").returncode == 1  # refuses to overwrite


@pytest.mark.skipif(
    NODE is None and os.environ.get("CS_REQUIRE_NODE") != "1",
    reason="Node.js is not installed",
)
def test_the_javascript_implementation_passes() -> None:
    assert NODE is not None, "CS_REQUIRE_NODE=1 but Node.js is missing"
    runner = REPO_ROOT / "interop" / "javascript" / "test" / "differential-runner.mjs"
    result = _tool("run", "--", NODE, str(runner))
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("248/248 cases agree")
