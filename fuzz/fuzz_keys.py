"""Coverage-guided fuzzing of the key readers (RFC-0036 gate 4).

HPKE public-key text, PKCS #8 PEM private keys, and v3 key files raise only
their documented errors. A v3 key file that is encrypted raises
``ValueError`` when no password is given, as ``parse_key`` documents.
"""

from __future__ import annotations

import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from cryptography_suite import CryptographySuiteError
from cryptography_suite.legacy import _keys as legacy_keys
from cryptography_suite.providers.hpke import (
    load_private_key_pem,
    load_public_key_text,
    public_key_text,
)

X25519 = x25519.X25519PrivateKey.from_private_bytes(bytes(range(32)))
P384 = ec.derive_private_key(0x5EED_F022, ec.SECP384R1())


def seeds() -> list[bytes]:
    pkcs8 = serialization.PrivateFormat.PKCS8
    pem = serialization.Encoding.PEM
    return [
        public_key_text(X25519.public_key()).encode(),
        X25519.private_bytes(pem, pkcs8, serialization.NoEncryption()),
        P384.private_bytes(pem, pkcs8, serialization.NoEncryption()),
        P384.public_key().public_bytes(
            pem, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        P384.private_bytes(pem, pkcs8, serialization.BestAvailableEncryption(b"fuzz")),
    ]


def test_one_input(data: bytes) -> None:
    try:
        load_public_key_text(data.decode("utf-8", "replace"))
    except (ValueError, CryptographySuiteError):
        pass
    try:
        load_private_key_pem(data)
    except ValueError:
        pass
    try:
        legacy_keys.parse_key(data, password=None)
    except (ValueError, CryptographySuiteError):
        pass


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
