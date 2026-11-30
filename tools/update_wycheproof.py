#!/usr/bin/env python3
"""Pin Project Wycheproof vectors for the primitives this SDK uses.

The files are fetched from C2SP/wycheproof at an exact commit (or read from
a local copy of that commit), stored gzip-compressed under
``tests/vectors/wycheproof/``, and listed with their SHA-256 in
``MANIFEST.json``; ``tests/unit/test_wycheproof.py`` verifies every
checksum before using a file.

    python tools/update_wycheproof.py --commit <sha>
    python tools/update_wycheproof.py --commit <sha> --from <directory>
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "tests" / "vectors" / "wycheproof"
SOURCE = (
    "https://raw.githubusercontent.com/C2SP/wycheproof/{commit}/testvectors_v1/{name}"
)
FILES = (
    "aes_gcm_test.json",
    "hkdf_sha256_test.json",
    "hkdf_sha512_test.json",
    "hmac_sha256_test.json",
    "x25519_test.json",
    "ecdh_secp384r1_ecpoint_test.json",
    "ed25519_test.json",
    "rsa_oaep_2048_sha256_mgf1sha256_test.json",
    "mlkem_768_test.json",
    "mlkem_1024_test.json",
    "mldsa_65_verify_test.json",
)


def _read(commit: str, name: str, local: Path | None) -> bytes:
    if local is not None:
        return (local / name).read_bytes()
    url = SOURCE.format(commit=commit, name=name)
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https URL
        data: bytes = response.read()
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--commit", required=True)
    parser.add_argument("--from", dest="local", type=Path)
    arguments = parser.parse_args(argv)
    if re.fullmatch(r"[0-9a-f]{40}", arguments.commit) is None:
        parser.error("--commit must be a full 40-character commit hash")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "source": "https://github.com/C2SP/wycheproof",
        "commit": arguments.commit,
        "license": "Apache-2.0",
        "files": {},
    }
    files: dict[str, str] = {}
    for name in FILES:
        data = _read(arguments.commit, name, arguments.local)
        json.loads(data)  # must be JSON
        files[name] = hashlib.sha256(data).hexdigest()
        (OUTPUT / f"{name}.gz").write_bytes(gzip.compress(data, mtime=0))
    manifest["files"] = files
    (OUTPUT / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"pinned {len(FILES)} files at {arguments.commit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
