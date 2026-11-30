"""Coverage-guided fuzzing of the envelope readers (RFC-0036 gate 4).

Each reader of untrusted envelope bytes either returns exactly the sealed
plaintext or raises one of the SDK's typed errors. Any other exception, or
any other plaintext, is a finding.
"""

from __future__ import annotations

import io
import sys
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric import x25519

from cryptography_suite import (
    CryptographySuiteError,
    EncryptionContext,
    Policy,
    Protector,
)
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers.hpke import HpkeRecipientProvider

# A fixed identity, so that seeds sealed at build time open here. It
# protects nothing and must never be used for anything else.
IDENTITY = x25519.X25519PrivateKey.from_private_bytes(bytes(range(32)))
CONTEXT = EncryptionContext({"tenant": "fuzz"}, purpose="fuzz")
PLAINTEXT = b"coverage-guided fuzzing: seed plaintext across records"
OFFSET, LENGTH = 3, 29

_PROVIDER = HpkeRecipientProvider()
_KEY = _PROVIDER.add_identity("fuzz", IDENTITY)
PROTECTOR = Protector(
    provider=_PROVIDER, policy=Policy(chunk_size=16), primary_key=_KEY
)


def seeds() -> list[bytes]:
    return [
        PROTECTOR.seal(PLAINTEXT, context=CONTEXT).data,
        PROTECTOR.seal(b"", context=CONTEXT).data,
    ]


def test_one_input(data: bytes) -> None:
    inspections: tuple[Callable[[], object], ...] = (
        lambda: inspect_envelope(data),
        lambda: inspect_envelope(io.BytesIO(data)),
    )
    for inspect in inspections:
        try:
            inspect()
        except CryptographySuiteError:
            pass
    reads: tuple[tuple[Callable[[], bytes], bytes], ...] = (
        (lambda: PROTECTOR.open(data, context=CONTEXT), PLAINTEXT),
        (
            lambda: PROTECTOR.open_range(
                data, offset=OFFSET, length=LENGTH, context=CONTEXT
            ),
            PLAINTEXT[OFFSET : OFFSET + LENGTH],
        ),
    )
    for read, expected in reads:
        try:
            result = read()
        except CryptographySuiteError:
            continue
        # Only this harness's key opens, and only seeds it sealed exist.
        if result not in (expected, b""):
            raise AssertionError("an altered envelope opened to other plaintext")


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
