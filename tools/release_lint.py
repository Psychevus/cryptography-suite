#!/usr/bin/env python3
"""Check ``dist/`` before publication.

Every distribution released together (the core and each provider under
``packages/``) must have exactly one pure-Python wheel and one sdist, all for
the version in ``--expect-version`` (normally the tag without its ``v``),
together with the CycloneDX SBOM. Nothing else may be uploaded to PyPI.

With ``--publishing``, which only the release workflow passes, no accepted
risk in ``docs/v4/security/risk-register.md`` may have passed its review
date (RFC-0036 gate 3): review it, then release. The rehearsal on every pull
request leaves it out, so an expired entry blocks a publication and not
unrelated work.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
REGISTER = ROOT / "docs" / "v4" / "security" / "risk-register.md"
RUNTIME_LOCK = ROOT / "fuzz" / "requirements.txt"


def check_sbom(path: Path, names: list[str], version: str) -> list[str]:
    """Check release identity and the pinned runtime in the generated inventory."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return ["cannot read the release SBOM"]
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return ["dist/sbom.cdx.json is not a CycloneDX document"]
    components = document.get("components")
    if not isinstance(components, list):
        return ["missing SBOM components"]
    expected = {name.replace("_", "-"): version for name in names}
    runtime = re.findall(
        r"^([a-z0-9.-]+)==([a-zA-Z0-9.]+)\s",
        RUNTIME_LOCK.read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )
    if "cryptography" not in dict(runtime):
        return ["runtime lock has no cryptography pin"]
    expected.update(runtime)
    errors = []
    for name, pin in expected.items():
        versions = [
            item.get("version")
            for item in components
            if isinstance(item, dict) and item.get("name") == name
        ]
        if versions != [pin]:
            errors.append(f"SBOM must list {name}=={pin} exactly once")
    return errors


def register_rows(text: str, section: str) -> list[list[str]]:
    """The cells of each risk in one section of the register."""
    rows = []
    current = None
    for line in text.splitlines():
        if line.startswith("## "):
            current = line.removeprefix("## ")
        elif current == section and line.startswith("| RR-"):
            rows.append([cell.strip() for cell in line.strip("|").split("|")])
    return rows


def expired_risks(text: str, today: date) -> list[str]:
    """Accepted risks past their review date, or without a readable one."""
    problems = []
    for cells in register_rows(text, "Accepted"):
        try:
            expires = date.fromisoformat(cells[-1])
        except ValueError:
            problems.append(f"{cells[0]}: no review date ({cells[-1]!r})")
            continue
        if expires < today:
            problems.append(f"{cells[0]}: accepted until {expires}; review it")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expect-version", required=True)
    parser.add_argument(
        "--publishing",
        action="store_true",
        help="also refuse accepted risks past their review date",
    )
    arguments = parser.parse_args()
    version = arguments.expect_version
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
        errors.extend(check_sbom(sbom, names, version))

    if arguments.publishing:
        today = datetime.now(UTC).date()
        errors.extend(expired_risks(REGISTER.read_text(encoding="utf-8"), today))

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
