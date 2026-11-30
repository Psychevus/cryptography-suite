#!/usr/bin/env python3
"""Pin the RFC 9180 test vectors for the ciphersuites COSE-HPKE registers.

The CFRG HPKE repository publishes ``test-vectors.json`` (about 6 MB: every
mode, suite, and 257 encryptions per case). This tool fetches it at an exact
commit (or reads a local copy), checks it against an expected SHA-256 when
one is given, and keeps only what single-shot COSE-HPKE exercises: the base
and PSK modes of the (KEM, KDF, AEAD) triples of draft-ietf-cose-hpke
section 4, each with its first encryption. The result is
``tests/vectors/hpke/rfc9180-cose-suites.json``; ``MANIFEST.json`` records
the source commit, the upstream file's SHA-256, and the result's SHA-256,
which ``tests/unit/test_cose_hpke.py`` verifies before use.

    python tools/update_hpke_vectors.py --commit <sha>
    python tools/update_hpke_vectors.py --commit <sha> --from <test-vectors.json>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "tests" / "vectors" / "hpke"
SOURCE = (
    "https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/"
    "{commit}/test-vectors.json"
)
# (KEM, KDF, AEAD) of HPKE-0 to HPKE-7, in that order.
COSE_SUITES = (
    (0x0010, 0x0001, 0x0001),
    (0x0011, 0x0002, 0x0002),
    (0x0012, 0x0003, 0x0002),
    (0x0020, 0x0001, 0x0001),
    (0x0020, 0x0001, 0x0003),
    (0x0021, 0x0003, 0x0002),
    (0x0021, 0x0003, 0x0003),
    (0x0010, 0x0001, 0x0002),
)
MODES = (0x00, 0x01)
FIELDS = (
    "mode",
    "kem_id",
    "kdf_id",
    "aead_id",
    "info",
    "skRm",
    "skEm",
    "pkRm",
    "pkEm",
    "enc",
    "psk",
    "psk_id",
    "shared_secret",
    "key",
    "base_nonce",
)


def _read(commit: str, local: Path | None) -> bytes:
    if local is not None:
        return local.read_bytes()
    url = SOURCE.format(commit=commit)
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - fixed https URL
        data: bytes = response.read()
    return data


def select(vectors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The base and PSK cases of the COSE-HPKE suites, first encryption only."""
    chosen = []
    for case in vectors:
        triple = (case["kem_id"], case["kdf_id"], case["aead_id"])
        if case["mode"] not in MODES or triple not in COSE_SUITES:
            continue
        entry = {field: case[field] for field in FIELDS if field in case}
        entry["encryption"] = case["encryptions"][0]
        chosen.append(entry)
    return chosen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--commit", required=True)
    parser.add_argument("--from", dest="local", type=Path)
    parser.add_argument("--sha256", help="expected SHA-256 of test-vectors.json")
    arguments = parser.parse_args(argv)
    if re.fullmatch(r"[0-9a-f]{40}", arguments.commit) is None:
        parser.error("--commit must be a full 40-character commit hash")
    data = _read(arguments.commit, arguments.local)
    upstream = hashlib.sha256(data).hexdigest()
    if arguments.sha256 is not None and arguments.sha256.lower() != upstream:
        parser.error(f"test-vectors.json has SHA-256 {upstream}")
    chosen = select(json.loads(data))
    text = json.dumps(chosen, indent=1, sort_keys=True) + "\n"
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "rfc9180-cose-suites.json").write_text(
        text, encoding="utf-8", newline="\n"
    )
    manifest = {
        "source": "https://github.com/cfrg/draft-irtf-cfrg-hpke",
        "file": "test-vectors.json",
        "commit": arguments.commit,
        "upstream_sha256": upstream,
        "selection": (
            "modes base and psk; the (KEM, KDF, AEAD) triples of "
            "draft-ietf-cose-hpke section 4; first encryption of each case"
        ),
        "files": {
            "rfc9180-cose-suites.json": hashlib.sha256(text.encode("utf-8")).hexdigest()
        },
    }
    (OUTPUT / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"pinned {len(chosen)} cases at {arguments.commit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
