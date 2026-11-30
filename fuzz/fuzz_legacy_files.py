"""Coverage-guided fuzzing of the v3 file readers (RFC-0036 gate 4).

The first input byte picks one of the four v3 formats; the rest is the file.
``open_legacy`` and the reader it returns raise only ``EnvelopeError`` or
``AuthenticationError``, and a file opens only to the plaintext it was
written with.

``raw-aes`` and ``password-aes-v3`` take the key derivation from the
caller, so they run with one PBKDF2 iteration here: the files then fail
authentication quickly, after every byte of them has been parsed. CSF files
record their key derivation, so they run with v3's own parameters, which
the reader bounds.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from cryptography_suite import CryptographySuiteError
from cryptography_suite.legacy import LegacyFormat, LegacyKdf, open_legacy

FORMATS = (
    LegacyFormat.RAW_AES,
    LegacyFormat.PORTABLE_AES_V3,
    LegacyFormat.CSF_V1,
    LegacyFormat.CSF_V2,
)
# The password of the committed v3 vectors, which are the seeds.
PASSWORD = b"correct horse battery staple"
CHEAP = LegacyKdf("pbkdf2", pbkdf2_iterations=1)
LIMIT = 1 << 16
# The plaintext of every seed: the vectors' "short" text.
SHORT = b"invoice 2026-0042: 1,200 EUR\n" * 3
VECTORS = (
    Path(__file__).resolve().parents[1]
    / "tests"
    / "vectors"
    / "legacy"
    / "v3-legacy-vectors.json"
)


def seeds() -> list[bytes]:
    document = json.loads(VECTORS.read_text(encoding="utf-8"))
    out = []
    for vector in document["vectors"]:
        if vector["plaintext"] != "short" or "file" not in vector:
            continue
        selector = FORMATS.index(LegacyFormat(vector["format"]))
        out.append(bytes([selector]) + bytes.fromhex(vector["file"]))
    return out


def test_one_input(data: bytes) -> None:
    if not data:
        return
    legacy_format = FORMATS[data[0] % len(FORMATS)]
    kdf = None if legacy_format.value.startswith("csf") else CHEAP
    try:
        reader = open_legacy(
            io.BytesIO(data[1:]),
            legacy_format=legacy_format,
            password=PASSWORD,
            kdf=kdf,
            max_plaintext_bytes=LIMIT,
        )
        plaintext = reader.read()
    except CryptographySuiteError:
        return
    # Only an unaltered seed opens, and every seed holds the same text.
    if plaintext != SHORT:
        raise AssertionError("a v3 file opened to plaintext it was not written with")


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
