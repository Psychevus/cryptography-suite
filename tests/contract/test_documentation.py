"""The documentation's code runs as published, and its links resolve.

Every ```python block of the README and of the user guide runs, in order,
in one namespace per file, inside an empty working directory. A block that
needs a cloud account is marked on the line before its fence with
``<!-- not-run: reason -->``: it is compiled, not run. A block marked
``<!-- requires: post-quantum -->`` runs only on a backend with ML-KEM.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from conftest import REPO_ROOT

from cryptography_suite.providers.hpke import post_quantum_available

REPOSITORY_URL = "https://github.com/Psychevus/cryptography-suite"
DOCS_URL = "https://psychevus.github.io/cryptography-suite"

_FENCE = re.compile(r"^```python\n(.*?)^```$", re.DOTALL | re.MULTILINE)
_MARKER = re.compile(r"<!-- (not-run|requires): ([^>]+?) -->\s*\Z")
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def _runnable_documents() -> list[Path]:
    guides = sorted((REPO_ROOT / "docs" / "guide").glob("*.md"))
    references = sorted((REPO_ROOT / "docs" / "reference").glob("*.md"))
    return [REPO_ROOT / "README.md", *guides, *references]


def _linked_documents() -> list[Path]:
    roots = [
        *_runnable_documents(),
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "SUPPORT.md",
        REPO_ROOT / "CODE_OF_CONDUCT.md",
        REPO_ROOT / "docs" / "v4" / "release-readiness.md",
        REPO_ROOT / "examples" / "README.md",
        REPO_ROOT / "conformance" / "README.md",
        REPO_ROOT / "interop" / "javascript" / "README.md",
        *sorted((REPO_ROOT / "packages").glob("*/README.md")),
        *sorted((REPO_ROOT / "docs" / "v4" / "security").glob("*.md")),
        *sorted((REPO_ROOT / "docs" / "v4" / "research").glob("*.md")),
        REPO_ROOT / "docs" / "v4" / "benchmarks.md",
    ]
    return [path for path in roots if path.is_file()]


def _blocks(path: Path) -> list[tuple[str, str | None, str | None]]:
    text = path.read_text(encoding="utf-8")
    blocks = []
    for match in _FENCE.finditer(text):
        before = text[: match.start()].rstrip("\n").rsplit("\n", 1)[-1]
        marker = _MARKER.search(before)
        kind, reason = (marker.group(1), marker.group(2)) if marker else (None, None)
        blocks.append((match.group(1), kind, reason))
    return blocks


@pytest.mark.parametrize(
    "document",
    _runnable_documents(),
    ids=lambda path: str(path.relative_to(REPO_ROOT)),
)
def test_python_blocks_run_as_published(
    document: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    namespace: dict[str, object] = {"__name__": f"doc_{document.stem}"}
    for number, (code, kind, reason) in enumerate(_blocks(document), start=1):
        compiled = compile(code, f"{document.name} block {number}", "exec")
        if kind == "not-run":
            continue
        if kind == "requires":
            assert reason == "post-quantum", reason
            if not post_quantum_available():
                continue
        exec(compiled, namespace)  # noqa: S102


def _target(document: Path, link: str) -> Path | None:
    """The repository file a link points to, or None for an external link."""
    for prefix in (f"{REPOSITORY_URL}/blob/main/", f"{REPOSITORY_URL}/tree/main/"):
        if link.startswith(prefix):
            return REPO_ROOT / link.removeprefix(prefix).split("#", 1)[0]
    if re.match(r"^[a-z]+:", link) or link.startswith("#"):
        return None
    return document.parent / link.split("#", 1)[0]


@pytest.mark.parametrize(
    "document",
    _linked_documents(),
    ids=lambda path: str(path.relative_to(REPO_ROOT)),
)
def test_links_to_the_repository_resolve(document: Path) -> None:
    text = document.read_text(encoding="utf-8")
    broken = []
    for link in _LINK.findall(text):
        target = _target(document, link)
        if target is not None and not target.exists():
            broken.append(link)
    assert broken == []


def test_every_guide_page_is_in_the_documentation_index() -> None:
    index = (REPO_ROOT / "docs" / "index.rst").read_text(encoding="utf-8")
    for folder in ("guide", "reference"):
        for page in (REPO_ROOT / "docs" / folder).glob("*.md"):
            assert f"{folder}/{page.stem}\n" in index, page.name


def test_the_readme_links_work_on_pypi() -> None:
    """PyPI renders the README without the repository, so links are absolute."""
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for link in _LINK.findall(text):
        assert link.startswith(("https://", "#")), link
