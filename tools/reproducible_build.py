#!/usr/bin/env python3
"""Build the wheel and sdist reproducibly into ``dist/``.

``SOURCE_DATE_EPOCH`` fixes the timestamps setuptools writes into the wheel.
The sdist is then rewritten with sorted members, zero ownership, a fixed
modification time, and a gzip header without a timestamp, so two builds of
the same commit produce identical bytes on any platform.
"""

from __future__ import annotations

import gzip
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import IO, cast

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
DEFAULT_EPOCH = "1700000000"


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


def build() -> list[Path]:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, PYTHONHASHSEED="0")
    DIST.mkdir(exist_ok=True)
    outputs: list[Path] = []
    with TemporaryDirectory() as temporary:
        subprocess.check_call(
            [sys.executable, "-m", "build", "--outdir", temporary],
            cwd=ROOT,
            env=env,
        )
        for artifact in sorted(Path(temporary).iterdir()):
            target = DIST / artifact.name
            if artifact.name.endswith(".tar.gz"):
                _normalize_sdist(artifact, target, int(epoch))
            else:
                target.write_bytes(artifact.read_bytes())
            outputs.append(target)
    return outputs


if __name__ == "__main__":
    for path in build():
        print(path.relative_to(ROOT))
