"""The release normalizer makes a Windows build match a Linux one.

The first cross-platform comparison in CI (#204) found every source file
identical and four members different: ``PKG-INFO`` and ``setup.cfg`` in the
sdist, and ``METADATA`` and ``RECORD`` in the wheel. setuptools writes the
first two in text mode, so on Windows they end lines with CRLF; ``METADATA``
is a copy of ``PKG-INFO``, and ``RECORD`` holds its digest.
"""

from __future__ import annotations

import base64
import hashlib
import io
import runpy
import tarfile
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TOOL: dict[str, Any] = runpy.run_path(str(ROOT / "tools" / "reproducible_build.py"))

METADATA = b"Metadata-Version: 2.4\nName: demo\nVersion: 1.0\n\nA description.\n"
SETUP_CFG = b"[egg_info]\ntag_build = \ntag_date = 0\n\n"
# A file from the checkout keeps its bytes, whatever they are.
SOURCE = b"print('kept')\r\n"


def _crlf(data: bytes) -> bytes:
    return data.replace(b"\n", b"\r\n")


def _sdist(path: Path, *, windows: bool) -> None:
    files = {
        "demo-1.0/PKG-INFO": _crlf(METADATA) if windows else METADATA,
        "demo-1.0/setup.cfg": _crlf(SETUP_CFG) if windows else SETUP_CFG,
        "demo-1.0/src/demo.py": SOURCE,
    }
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o666 if windows else 0o644
            archive.addfile(info, io.BytesIO(data))


def _wheel(path: Path, *, windows: bool) -> None:
    metadata = _crlf(METADATA) if windows else METADATA
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo/__init__.py", SOURCE)
        archive.writestr("demo-1.0.dist-info/METADATA", metadata)
        archive.writestr("demo-1.0.dist-info/RECORD", b"stale,,\n")


def test_windows_and_linux_sdists_normalize_to_the_same_bytes(tmp_path: Path) -> None:
    outputs = []
    for windows in (False, True):
        source = tmp_path / f"in-{windows}.tar.gz"
        target = tmp_path / f"out-{windows}.tar.gz"
        _sdist(source, windows=windows)
        TOOL["_normalize_sdist"](source, target, 1700000000)
        outputs.append(target.read_bytes())
    assert outputs[0] == outputs[1]
    with tarfile.open(fileobj=io.BytesIO(outputs[1])) as archive:
        read = {
            member.name: archive.extractfile(member).read()  # type: ignore[union-attr]
            for member in archive.getmembers()
        }
    assert read == {
        "demo-1.0/PKG-INFO": METADATA,
        "demo-1.0/setup.cfg": SETUP_CFG,
        "demo-1.0/src/demo.py": SOURCE,
    }


def test_windows_and_linux_wheels_normalize_to_the_same_bytes(tmp_path: Path) -> None:
    outputs = []
    for windows in (False, True):
        source = tmp_path / f"in-{windows}.whl"
        target = tmp_path / f"out-{windows}.whl"
        _wheel(source, windows=windows)
        TOOL["_normalize_wheel"](source, target, 1700000000)
        outputs.append(target.read_bytes())
    assert outputs[0] == outputs[1]
    with zipfile.ZipFile(io.BytesIO(outputs[1])) as archive:
        names = archive.namelist()
        assert names[-1] == "demo-1.0.dist-info/RECORD"
        assert archive.read("demo/__init__.py") == SOURCE
        assert archive.read("demo-1.0.dist-info/METADATA") == METADATA
        record = archive.read("demo-1.0.dist-info/RECORD").decode().splitlines()
    digest = base64.urlsafe_b64encode(hashlib.sha256(METADATA).digest())
    assert record == [
        "demo-1.0.dist-info/METADATA,sha256="
        f"{digest.rstrip(b'=').decode()},{len(METADATA)}",
        "demo/__init__.py,sha256="
        + base64.urlsafe_b64encode(hashlib.sha256(SOURCE).digest())
        .rstrip(b"=")
        .decode()
        + f",{len(SOURCE)}",
        "demo-1.0.dist-info/RECORD,,",
    ]
