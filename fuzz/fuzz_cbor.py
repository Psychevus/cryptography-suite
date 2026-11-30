"""Coverage-guided fuzzing of the two CBOR decoders (RFC-0036 gate 4).

The envelope's strict CBOR decoder accepts only deterministic encodings, so
whatever it accepts must encode back to exactly the same bytes. The COSE
decoder raises only ``EnvelopeError`` or ``AuthenticationError``.
"""

from __future__ import annotations

import sys

from cryptography_suite import AuthenticationError, EnvelopeError
from cryptography_suite._internal import cbor
from cryptography_suite.cose import _cbor as cose_cbor


def seeds() -> list[bytes]:
    return [
        cbor.encode({1: [0, 1, 23, 24, 255, 65_536], "text": "ü", 2: b"\x00\xff"}),
        cbor.encode([[], {}, [[b""]], 2**64 - 1]),
        bytes.fromhex("a201020304"),
    ]


def test_one_input(data: bytes) -> None:
    try:
        value = cbor.decode(data)
    except cbor.CBORError:
        pass
    else:
        if cbor.encode(value) != data:
            raise AssertionError("the strict decoder accepted a non-canonical item")
    try:
        cose_cbor.decode(data)
    except (EnvelopeError, AuthenticationError):
        pass


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
