"""Sphinx configuration. Build after ``pip install -e ".[docs]"``."""

from importlib.metadata import version as _distribution_version

project = "cryptography-suite"
author = "Mojtaba Zaferanloo"
copyright = "2024-2026, Mojtaba Zaferanloo"
release = _distribution_version("cryptography-suite")
version = release

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "myst_parser",
    "sphinxcontrib.mermaid",
]
source_suffix = {".rst": "restructuredtext", ".md": "markdown"}
myst_fence_as_directive = ["mermaid"]
myst_enable_extensions = ["tasklist"]
myst_heading_anchors = 3
autodoc_typehints = "description"
autodoc_member_order = "bysource"
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

html_theme = "furo"
html_title = f"Cryptography Suite {release}"
