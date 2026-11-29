"""The README quick start must run exactly as published."""

from __future__ import annotations

import re

from conftest import REPO_ROOT


def test_readme_quick_start_runs_as_published(capsys: object) -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Quick start", 1)[1]
    match = re.search(r"```python\n(.*?)```", section, flags=re.DOTALL)
    assert match is not None
    namespace: dict[str, object] = {"__name__": "readme_quick_start"}
    exec(compile(match.group(1), "README.md", "exec"), namespace)  # noqa: S102
    assert namespace["envelope"] is not None
