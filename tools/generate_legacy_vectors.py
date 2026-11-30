#!/usr/bin/env python3
"""Generate the v3 legacy test vectors with the original v3 code (RFC-0008).

RFC-0008 requires vectors "created from independently verified fixtures".
These come from the v3 implementation itself, run from git history:

* ``raw-aes`` and ``password-aes-v3``: ``encrypt_file`` and ``aes_encrypt``
  of the 3.0.0 release, the version published on PyPI;
* ``csf-v2``: ``encrypt_file`` of the unreleased 3.x line at the Phase 1
  baseline commit, which introduced the CSF header;
* ``csf-v1``: no v3 code ever wrote it (the baseline only reads it), so the
  generator builds it from the baseline's parser rules, and the baseline's
  own ``decrypt_file(allow_legacy_format=True)`` must open it.

Every vector is decrypted again by the v3 code that defines it. v3 and v4
share the package name, so v3 runs in a subprocess with only its own tree on
``sys.path``. The outputs are randomized (salts and nonces), so this tool is
run once; ``tests/vectors/legacy/v3-legacy-vectors.json`` records the
result and its provenance.

    python tools/generate_legacy_vectors.py --release DIR --baseline DIR

``--release`` is a directory holding the 3.0.0 files ``constants.py``,
``errors.py``, ``utils.py``, ``debug.py``, and ``symmetric/{aes,kdf}.py``
as a ``cryptography_suite`` package; ``--baseline`` is a checkout of the
baseline commit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "tests" / "vectors" / "legacy" / "v3-legacy-vectors.json"
RELEASE = "3.0.0"
BASELINE = "fb8b0f39c4c598adbd8ffb85667acf3f37174b77"
PASSWORD = "correct horse battery staple"
KDFS = ("scrypt", "pbkdf2", "argon2")
SHORT = b"invoice 2026-0042: 1,200 EUR\n" * 3
# More than one 64 KiB CSF chunk, as a reproducible pattern.
LONG = bytes(range(256)) * 280

_RUNNER = r"""
import base64, json, os, struct, sys, tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cryptography_suite.symmetric.aes as aes
from cryptography_suite.symmetric.kdf import select_kdf

job = json.load(sys.stdin)
plaintext = bytes.fromhex(job["plaintext"])
work = tempfile.mkdtemp()
source, sealed, back = (os.path.join(work, n) for n in ("in", "out", "back"))
with open(source, "wb") as f:
    f.write(plaintext)
kind, kdf, password = job["kind"], job["kdf"], job["password"]
if kind == "password-aes-v3":
    text = aes.aes_encrypt(plaintext.decode(), password, kdf)
    assert aes.aes_decrypt(text, password, kdf).encode() == plaintext
    print(json.dumps({"encoded": text}))
    raise SystemExit
if kind == "csf-v1":
    salt, nonce = os.urandom(16), os.urandom(12)
    key = select_kdf(password, salt, kdf)
    kdf_id = {"scrypt": 1, "pbkdf2": 2, "argon2": 3}[kdf]
    header = b"CSF!" + bytes([1, kdf_id, 16, 12]) + struct.pack(">I", 64 * 1024)
    header += salt + nonce
    with open(sealed, "wb") as f:
        f.write(header + AESGCM(key).encrypt(nonce, plaintext, None))
    aes.decrypt_file(sealed, back, password, kdf, allow_legacy_format=True)
else:
    aes.encrypt_file(source, sealed, password, kdf)
    aes.decrypt_file(sealed, back, password, kdf)
with open(back, "rb") as f:
    assert f.read() == plaintext
with open(sealed, "rb") as f:
    print(json.dumps({"file": f.read().hex()}))
"""


def _run(tree: Path, kind: str, kdf: str, plaintext: bytes) -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("CRYPTOSUITE_", "PYTHON"))
    }
    environment["PYTHONPATH"] = str(tree)
    completed = subprocess.run(
        [sys.executable, "-c", _RUNNER],
        input=json.dumps(
            {
                "kind": kind,
                "kdf": kdf,
                "password": PASSWORD,
                "plaintext": plaintext.hex(),
            }
        ),
        capture_output=True,
        text=True,
        env=environment,
        check=True,
        timeout=300,
    )
    result: dict[str, str] = json.loads(completed.stdout)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    arguments = parser.parse_args()
    sources = {
        "raw-aes": (arguments.release, f"{RELEASE}: symmetric/aes.py encrypt_file"),
        "password-aes-v3": (
            arguments.release,
            f"{RELEASE}: symmetric/aes.py aes_encrypt",
        ),
        "csf-v2": (arguments.baseline, f"{BASELINE}: symmetric/aes.py encrypt_file"),
        "csf-v1": (
            arguments.baseline,
            f"constructed; opened by {BASELINE}: "
            "decrypt_file(allow_legacy_format=True)",
        ),
    }
    vectors = []
    for kind, (tree, provenance) in sources.items():
        for kdf in KDFS:
            plaintexts = [SHORT] + (
                [LONG] if kind == "csf-v2" and kdf == "scrypt" else []
            )
            for plaintext in plaintexts:
                result = _run(tree, kind, kdf, plaintext)
                vectors.append(
                    {
                        "format": kind,
                        "kdf": kdf,
                        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
                        "plaintext_length": len(plaintext),
                        "plaintext": "short" if plaintext is SHORT else "long",
                        "provenance": provenance,
                        **result,
                    }
                )
    document = {
        "schema": "cs-legacy-vectors/1",
        "password": PASSWORD,
        "plaintexts": {
            "short": SHORT.hex(),
            "long": "bytes(range(256)) * 280",
        },
        "kdf_parameters": {
            "scrypt": {"n": 2**14, "r": 8, "p": 1},
            "pbkdf2": {"hash": "sha256", "iterations": 100_000},
            "argon2": {"memory_kib": 65536, "iterations": 3, "lanes": 1},
        },
        "vectors": vectors,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"Wrote {len(vectors)} vectors to {OUTPUT.relative_to(ROOT)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
