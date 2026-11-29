#!/usr/bin/env python3
"""Check ``dist/`` before publication.

Exactly one pure-Python wheel and one sdist must exist, both for the version
in ``--expect-version`` (normally the tag without its ``v``), together with
the CycloneDX SBOM. Nothing else may be uploaded to PyPI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-version", required=True)
    version = parser.parse_args().expect_version
    errors: list[str] = []

    wheels = sorted(DIST.glob("*.whl"))
    sdists = sorted(DIST.glob("*.tar.gz"))
    expected_wheel = f"cryptography_suite-{version}-py3-none-any.whl"
    expected_sdist = f"cryptography_suite-{version}.tar.gz"
    if [path.name for path in wheels] != [expected_wheel]:
        errors.append(
            f"expected only {expected_wheel}, found {[p.name for p in wheels]}"
        )
    if [path.name for path in sdists] != [expected_sdist]:
        errors.append(
            f"expected only {expected_sdist}, found {[p.name for p in sdists]}"
        )

    sbom = DIST / "sbom.cdx.json"
    if not sbom.is_file():
        errors.append("dist/sbom.cdx.json is missing")
    else:
        document = json.loads(sbom.read_text(encoding="utf-8"))
        if document.get("bomFormat") != "CycloneDX":
            errors.append("dist/sbom.cdx.json is not a CycloneDX document")

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
