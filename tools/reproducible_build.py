#!/usr/bin/env python3
"""Build the wheel and sdist reproducibly into ``dist/``.

``SOURCE_DATE_EPOCH`` fixes the timestamps setuptools writes. Both archives
are then rewritten so that nothing of the machine that built them remains:

* the sdist with sorted members, zero ownership, fixed modes and
  modification times, and a gzip header without a timestamp;
* the wheel with sorted entries (``RECORD`` last), fixed modes, Unix
  attributes, and fixed timestamps, so a build on Windows, where files carry
  no Unix modes, matches one on Linux (RFC-0035 SC-2).

Releases build with ``--no-isolation`` inside the hashed environment of
``requirements-build.txt``, which also fixes the setuptools version that the
wheel names as its generator.
"""

from __future__ import annotations

import argparse
import gzip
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
DEFAULT_EPOCH = "1700000000"
# ZIP timestamps cannot express anything before 1980.
_ZIP_EPOCH = 315532800


def _normalize_sdist(source: Path, target: Path, epoch: int) -> None:
    with tarfile.open(source, "r:gz") as archive:
        members = sorted(archive.getmembers(), key=lambda member: member.name)
        payload = {
            member.name: archive.extractfile(member).read()  # type: ignore[union-attr]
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
                    out.addfile(member, io.BytesIO(payload[member.name]))
    target.write_bytes(buffer.getvalue())


def _normalize_wheel(source: Path, target: Path, epoch: int) -> None:
    date_time = time.gmtime(max(epoch, _ZIP_EPOCH))[:6]
    with zipfile.ZipFile(source) as archive:
        entries = [
            (info.filename, archive.read(info))
            for info in archive.infolist()
            if not info.is_dir()
        ]
    # RECORD lists every other file, so tools expect it last.
    entries.sort(key=lambda entry: (entry[0].endswith(".dist-info/RECORD"), entry[0]))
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
        subprocess.check_call([*command, "--outdir", temporary], cwd=ROOT, env=env)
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
