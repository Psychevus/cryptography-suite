#!/usr/bin/env python3
"""Check ``dist/`` before publication.

Every distribution released together (the core and each provider under
``packages/``) must have exactly one pure-Python wheel and one sdist, all for
the version in ``--expect-version`` (normally the tag without its ``v``),
together with the CycloneDX SBOM. Nothing else may be uploaded to PyPI.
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

    names = ["cryptography_suite"] + [
        package.name.replace("-", "_")
        for package in sorted((ROOT / "packages").glob("cryptography-suite-*"))
    ]
    expected_wheels = sorted(f"{name}-{version}-py3-none-any.whl" for name in names)
    expected_sdists = sorted(f"{name}-{version}.tar.gz" for name in names)
    wheels = [path.name for path in sorted(DIST.glob("*.whl"))]
    sdists = [path.name for path in sorted(DIST.glob("*.tar.gz"))]
    if wheels != expected_wheels:
        errors.append(f"expected exactly {expected_wheels}, found {wheels}")
    if sdists != expected_sdists:
        errors.append(f"expected exactly {expected_sdists}, found {sdists}")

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
