"""Every example in ``examples/`` runs to completion, as a user would run it."""

from __future__ import annotations

import subprocess
import sys

import pytest
from conftest import REPO_ROOT

EXAMPLES = sorted((REPO_ROOT / "examples").glob("*.py"))


def test_every_example_is_listed() -> None:
    index = (REPO_ROOT / "examples" / "README.md").read_text(encoding="utf-8")
    assert EXAMPLES
    for example in EXAMPLES:
        assert f"`{example.name}`" in index


@pytest.mark.parametrize("example", EXAMPLES, ids=[path.stem for path in EXAMPLES])
def test_the_example_runs(example: object) -> None:
    completed = subprocess.run(
        [sys.executable, str(example)],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=REPO_ROOT,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.rstrip().endswith(": ok")
