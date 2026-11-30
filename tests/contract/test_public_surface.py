"""The public surface changes only on purpose (RFC-0010 API and CLI freeze).

``tests/contract/snapshots/public-surface.txt`` records every public name,
signature, enum value, and error code of the package and its provider
distributions, the CLI's commands, options, and exit codes, and the format
and schema identifiers. A change to any of them fails here until the
snapshot is regenerated, so it is reviewed as a diff.
"""

from __future__ import annotations

import subprocess
import sys

from conftest import REPO_ROOT


def test_the_public_surface_matches_its_snapshot() -> None:
    completed = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tools" / "api_snapshot.py"), "--check"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=REPO_ROOT,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_the_snapshot_covers_the_frozen_contracts() -> None:
    snapshot = REPO_ROOT / "tests" / "contract" / "snapshots" / "public-surface.txt"
    text = snapshot.read_text(encoding="utf-8")
    for expected in (
        "module cryptography_suite\n",
        "class Protector(",
        "    method seal(",
        "cli cryptosuite\n",
        "  command encrypt\n",
        "  exit 4 AUTHENTICATION_FAILED (authentication)\n",
        "  envelope cryptography-suite-envelope 4.0\n",
        "  json cryptosuite-status/1\n",
        "module cryptography_suite_aws_kms\n",
    ):
        assert expected in text, expected
