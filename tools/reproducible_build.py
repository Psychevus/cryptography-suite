#!/usr/bin/env python3
"""Build every distribution's wheel and sdist reproducibly into ``dist/``.

The core distribution and each provider distribution under ``packages/`` are
released together, at one version, from one tag.

``SOURCE_DATE_EPOCH`` fixes the timestamps setuptools writes. Both archives
are then rewritten so that nothing of the machine that built them remains:

* the sdist with sorted members, zero ownership, fixed modes and
  modification times, and a gzip header without a timestamp;
* the wheel with sorted entries (``RECORD`` last), fixed modes, Unix
  attributes, and fixed timestamps, so a build on Windows, where files carry
  no Unix modes, matches one on Linux (RFC-0035 SC-2).

setuptools writes ``PKG-INFO`` and the sdist's ``setup.cfg`` in text mode,
so on Windows they end lines with CRLF, and the wheel's ``METADATA`` is a
copy of ``PKG-INFO``. Those generated files, and only those, get LF line
endings, and the wheel's ``RECORD`` is rebuilt from the final bytes. Files
from the checkout are copied unchanged.

Releases build with ``--no-isolation`` inside the hashed environment of
``requirements-build.txt``, which also fixes the setuptools version that the
wheel names as its generator.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import IO, cast

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
#: The core first, then the provider distributions, released in lockstep.
PROJECTS = [ROOT, *sorted((ROOT / "packages").glob("cryptography-suite-*"))]
DEFAULT_EPOCH = "1700000000"
# ZIP timestamps cannot express anything before 1980.
_ZIP_EPOCH = 315532800


def _generated_text(name: str) -> bool:
    """Whether setuptools wrote ``name`` in text mode (see the module notes)."""
    return name.rsplit("/", 1)[-1] in {"PKG-INFO", "setup.cfg"} or name.endswith(
        ".dist-info/METADATA"
    )


def _lf(name: str, data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n") if _generated_text(name) else data


def _record(name: str, entries: list[tuple[str, bytes]]) -> bytes:
    """``RECORD`` for ``entries``: a SHA-256 digest and size for every file."""
    rows = []
    for entry, data in entries:
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        rows.append(f"{entry},sha256={digest.rstrip(b'=').decode()},{len(data)}")
    return "".join(row + "\n" for row in [*rows, f"{name},,"]).encode()


def _normalize_sdist(source: Path, target: Path, epoch: int) -> None:
    with tarfile.open(source, "r:gz") as archive:
        members = sorted(archive.getmembers(), key=lambda member: member.name)
        payload = {
            member.name: _lf(
                member.name,
                archive.extractfile(member).read(),  # type: ignore[union-attr]
            )
            for member in members
            if member.isfile()
        }
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0, filename="") as gz:
        stream = cast(IO[bytes], gz)
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as out:
            for member in members:
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                member.mtime = epoch
                member.pax_headers = {}
                if member.isdir():
                    member.mode = 0o755
                    out.addfile(member)
                elif member.isfile():
                    member.mode = 0o644
                    member.size = len(payload[member.name])
                    out.addfile(member, io.BytesIO(payload[member.name]))
    target.write_bytes(buffer.getvalue())


def _normalize_wheel(source: Path, target: Path, epoch: int) -> None:
    date_time = time.gmtime(max(epoch, _ZIP_EPOCH))[:6]
    with zipfile.ZipFile(source) as archive:
        entries = sorted(
            (info.filename, _lf(info.filename, archive.read(info)))
            for info in archive.infolist()
            if not info.is_dir()
        )
    # RECORD lists every other file, so tools expect it last; it is rebuilt
    # because line endings may have changed above.
    record = next(name for name, _ in entries if name.endswith(".dist-info/RECORD"))
    files = [(name, data) for name, data in entries if name != record]
    entries = [*files, (record, _record(record, files))]
    buffer = io.BytesIO()
    with zipfile.ZipFile(
        buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as out:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=date_time)
            info.create_system = 3  # Unix, so the mode below is meaningful
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            out.writestr(info, data)
    target.write_bytes(buffer.getvalue())


def build(*, isolation: bool = True) -> list[Path]:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, PYTHONHASHSEED="0")
    DIST.mkdir(exist_ok=True)
    outputs: list[Path] = []
    command = [sys.executable, "-m", "build"]
    if not isolation:
        command.append("--no-isolation")
    with TemporaryDirectory() as temporary:
        for project in PROJECTS:
            subprocess.check_call(
                [*command, "--outdir", temporary, str(project)], cwd=ROOT, env=env
            )
        for artifact in sorted(Path(temporary).iterdir()):
            target = DIST / artifact.name
            if artifact.name.endswith(".tar.gz"):
                _normalize_sdist(artifact, target, int(epoch))
            elif artifact.name.endswith(".whl"):
                _normalize_wheel(artifact, target, int(epoch))
            else:
                target.write_bytes(artifact.read_bytes())
            outputs.append(target)
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--no-isolation",
        action="store_true",
        help="build in the current environment (requirements-build.txt)",
    )
    arguments = parser.parse_args()
    for path in build(isolation=not arguments.no_isolation):
        print(path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
