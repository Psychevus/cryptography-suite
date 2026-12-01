"""Every residual risk is registered completely (RFC-0036 gate 3)."""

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


def _rows(section: str) -> list[list[str]]:
    rows: list[list[str]] = TOOL["register_rows"](REGISTER.read_text("utf-8"), section)
    return rows


def _residual_risks(rfc: str) -> list[str]:
    name, heading = REVIEWS[rfc]
    text = (ROOT / "docs" / "v4" / "rfcs" / name).read_text("utf-8")
    section = text.split(f"\n{heading}\n", 1)[1].split("\n## ", 1)[0]
    return re.findall(r"^- \*\*(.+?)\.\*\*", section, flags=re.MULTILINE)


def test_every_risk_has_one_identifier() -> None:
    identifiers = [row[0] for row in _rows("Accepted") + _rows("Closed")]
    assert all(re.fullmatch(r"RR-[1-9][0-9]*", name) for name in identifiers)
    assert len(identifiers) == len(set(identifiers))


def test_every_accepted_risk_has_owner_rationale_control_and_expiry() -> None:
    for identifier, risk, source, rationale, control, owner, expires in _rows(
        "Accepted"
    ):
        assert risk and source and rationale and control, identifier
        assert owner in OWNERS, identifier
        assert date.fromisoformat(expires), identifier


def test_every_closed_risk_names_its_fix_and_date() -> None:
    for identifier, risk, source, fixed_by, closed in _rows("Closed"):
        assert risk and source and fixed_by, identifier
        assert date.fromisoformat(closed), identifier


def test_every_residual_risk_of_the_reviews_is_registered() -> None:
    # A fixed risk moves to the closed list; the review keeps its record.
    sources = {row[2] for row in _rows("Accepted") + _rows("Closed")}
    expected = {f"{rfc}: {title}" for rfc in REVIEWS for title in _residual_risks(rfc)}
    assert len(expected) == 11
    assert expected <= sources, sorted(expected - sources)
