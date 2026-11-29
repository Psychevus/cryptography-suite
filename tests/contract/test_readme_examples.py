"""README examples must run exactly as published."""

from __future__ import annotations

import re

import pytest
from conftest import REPO_ROOT

from cryptography_suite.providers.hpke import HybridPrivateKey, post_quantum_available


def _block(section: str) -> str:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    body = readme.split(f"## {section}\n", 1)[1]
    match = re.search(r"```python\n(.*?)```", body, flags=re.DOTALL)
    assert match is not None
    return match.group(1)


def _run(code: str, namespace: dict[str, object]) -> None:
    exec(compile(code, "README.md", "exec"), namespace)  # noqa: S102


def test_readme_quick_start_runs_as_published() -> None:
    namespace: dict[str, object] = {"__name__": "readme_quick_start"}
    _run(_block("Quick start"), namespace)
    assert namespace["envelope"] is not None


@pytest.mark.skipif(not post_quantum_available(), reason="backend has no ML-KEM")
def test_readme_post_quantum_example_runs_after_the_quick_start() -> None:
    namespace: dict[str, object] = {"__name__": "readme_post_quantum"}
    _run(_block("Quick start"), namespace)
    _run(_block("Post-quantum recipients"), namespace)
    assert isinstance(namespace["identity"], HybridPrivateKey)
    bundle = namespace["pem_bundle"]
    assert isinstance(bundle, bytes)
    assert bundle.count(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") == 2
