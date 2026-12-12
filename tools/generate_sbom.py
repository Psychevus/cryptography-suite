#!/usr/bin/env python3
"""Write a CycloneDX SBOM for the released wheels' runtime environment.

Every wheel in ``dist/`` (the core and the provider distributions) is
installed into a fresh environment with the hashed minimal runtime lock.
``cyclonedx-py environment`` describes that installation, including the
environment's pip. It excludes optional vendor SDKs. Requires
``cyclonedx-bom`` 9 (pinned in requirements-release.txt); the output is
reproducible, with its timestamp taken from ``SOURCE_DATE_EPOCH``.
"""

from __future__ import annotations

import subprocess
import sys
import venv
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
OUTPUT = DIST / "sbom.cdx.json"


def main() -> int:
    wheels = sorted(DIST.glob("*.whl"))
    if not any(path.name.startswith("cryptography_suite-") for path in wheels):
        print("expected the cryptography_suite wheel in dist/", file=sys.stderr)
        return 1
    with TemporaryDirectory() as temporary:
        environment = Path(temporary) / "sbom-env"
        venv.EnvBuilder(with_pip=True).create(environment)
        scripts = "Scripts" if sys.platform == "win32" else "bin"
        python = (
            environment
            / scripts
            / ("python.exe" if sys.platform == "win32" else "python")
        )
        pip = [str(python), "-I", "-m", "pip", "--disable-pip-version-check"]
        subprocess.check_call(
            [
                *pip,
                "install",
                "--require-hashes",
                "--only-binary",
                ":all:",
                "-r",
                str(ROOT / "fuzz" / "requirements.txt"),
            ]
        )
        subprocess.check_call([*pip, "install", "--no-index", *map(str, wheels)])
        subprocess.check_call([*pip, "check"])
        subprocess.check_call(
            [
                sys.executable,
                "-m",
                "cyclonedx_py",
                "environment",
                "--output-format",
                "JSON",
                "--output-reproducible",
                "--output-file",
                str(OUTPUT),
                str(python),
            ]
        )
    print(OUTPUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
