"""The issue forms that collect RFC-0036's external evidence stay usable.

Each form must parse as YAML, carry the title the review guide names, and be
linked from the review guide, so a review, a rebuild, or a trial reported
through it is recorded the way the release gates expect.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FORMS = ROOT / ".github" / "ISSUE_TEMPLATE"
GUIDE = ROOT / "docs" / "v4" / "security" / "review-guide.md"
yaml: Any = importlib.import_module("yaml")
# Form file -> (title prefix, label) as the review guide describes them.
EXPECTED = {
    "external-review.yml": ("Review: ", "review"),
    "rebuild.yml": ("Rebuild: v", "rebuild"),
    "trial.yml": ("Trial: ", "trial"),
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_evidence_form_is_valid_and_linked(name: str) -> None:
    form = yaml.safe_load((FORMS / name).read_text(encoding="utf-8"))
    title, label = EXPECTED[name]
    assert form["title"] == title
    assert form["labels"] == [label]
    assert form["name"] and form["description"]
    ids = [field["id"] for field in form["body"] if "id" in field]
    assert len(ids) == len(set(ids))
    for field in form["body"]:
        assert field["type"] in {
            "markdown",
            "input",
            "textarea",
            "dropdown",
            "checkboxes",
        }
        assert "attributes" in field
    # A required "stake" question or condition decides whether it counts.
    assert "stake" in ids or "conditions" in ids
    guide = GUIDE.read_text(encoding="utf-8")
    assert f"issues/new?template={name}" in guide
    assert f"`{title}" in guide.replace("<area>", "").replace("<version>", "")


def test_blank_issues_stay_disabled() -> None:
    config = yaml.safe_load((FORMS / "config.yml").read_text(encoding="utf-8"))
    assert config["blank_issues_enabled"] is False
