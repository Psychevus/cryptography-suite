"""Coverage-guided fuzzing of the COSE-HPKE decoders (RFC-0036 gate 4).

``decrypt0`` and ``decrypt`` raise only ``EnvelopeError`` or
``AuthenticationError``; ``decode_key`` raises only ``ValueError``.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric import ec, x25519

from cryptography_suite import AuthenticationError, EnvelopeError, cose

# Fixed keys, so that seeds made at build time decrypt here. They protect
# nothing.
P256 = ec.derive_private_key(0x5EED_F022, ec.SECP256R1())
X25519 = x25519.X25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
ERRORS = (EnvelopeError, AuthenticationError)


def seeds() -> list[bytes]:
    return [
        cose.encrypt0(
            b"seed", P256.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_0, kid=b"k"
        ),
        cose.encrypt(
            b"seed",
            [
                cose.Recipient(P256.public_key(), cose.HpkeAlgorithm.HPKE_0_KE),
                cose.Recipient(X25519.public_key(), cose.HpkeAlgorithm.HPKE_4_KE),
            ],
        ),
        cose.encode_key(P256, algorithm=cose.HpkeAlgorithm.HPKE_0, kid=b"k"),
    ]


def test_one_input(data: bytes) -> None:
    attempts: tuple[Callable[[], object], ...] = (
        lambda: cose.decrypt0(data, P256),
        lambda: cose.decrypt(data, X25519),
    )
    for attempt in attempts:
        try:
            attempt()
        except ERRORS:
            pass
    try:
        cose.decode_key(data)
    except ValueError:
        pass


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
