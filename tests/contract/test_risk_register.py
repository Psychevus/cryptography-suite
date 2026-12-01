"""Every accepted residual risk is registered completely (RFC-0036 gate 3)."""

from __future__ import annotations

import re
import runpy
from datetime import date
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REGISTER = ROOT / "docs" / "v4" / "security" / "risk-register.md"
TOOL: dict[str, Any] = runpy.run_path(str(ROOT / "tools" / "release_lint.py"))
OWNERS = {"Security owner", "Release engineering"}
# The section of each review that lists the risks it accepts.
REVIEWS = {
    "RFC-0031": ("RFC-0031-security-audit.md", "## Residual risks and recommendations"),
    "RFC-0035": ("RFC-0035-blind-review.md", "## Residual risks"),
}


def _rows() -> list[list[str]]:
    rows: list[list[str]] = TOOL["accepted_risks"](REGISTER.read_text("utf-8"))
    return rows


def _residual_risks(rfc: str) -> list[str]:
    name, heading = REVIEWS[rfc]
    text = (ROOT / "docs" / "v4" / "rfcs" / name).read_text("utf-8")
    section = text.split(f"\n{heading}\n", 1)[1].split("\n## ", 1)[0]
    return re.findall(r"^- \*\*(.+?)\.\*\*", section, flags=re.MULTILINE)


def test_every_accepted_risk_has_owner_rationale_control_and_expiry() -> None:
    rows = _rows()
    assert [row[0] for row in rows] == [f"RR-{n}" for n in range(1, len(rows) + 1)]
    for identifier, risk, source, rationale, control, owner, expires in rows:
        assert risk and source and rationale and control, identifier
        assert owner in OWNERS, identifier
        assert date.fromisoformat(expires), identifier


def test_every_residual_risk_of_the_reviews_is_registered() -> None:
    sources = {row[2] for row in _rows()}
    expected = {f"{rfc}: {title}" for rfc in REVIEWS for title in _residual_risks(rfc)}
    assert len(expected) == 11
    assert expected <= sources, sorted(expected - sources)
