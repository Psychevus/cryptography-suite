"""Seal and open with an offline HPKE identity; no service needed.

python examples/quickstart.py
"""

from __future__ import annotations

from cryptography_suite import (
    ContextMismatchError,
    EncryptionContext,
    Policy,
    Protector,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)


def main() -> None:
    identity = generate_private_key()  # X25519; keep it offline in practice

    # A service that only seals holds the public key: it can never open.
    sealing_side = HpkeRecipientProvider()
    archive = sealing_side.add_recipient("archive", identity.public_key())
    sealer = Protector(provider=sealing_side, policy=Policy(), primary_key=archive)

    context = EncryptionContext({"tenant": "acme"}, purpose="invoice-archive")
    envelope = sealer.seal(b"invoice #4471: 12,500 EUR", context=context)

    # The reader holds the private key.
    reading_side = HpkeRecipientProvider()
    reading_side.add_identity("archive", identity)
    reader = Protector(provider=reading_side, policy=Policy(), primary_key=archive)
    assert reader.open(envelope, context=context) == b"invoice #4471: 12,500 EUR"

    # The context is bound: the same bytes under another tenant do not open.
    try:
        reader.open(
            envelope,
            context=EncryptionContext({"tenant": "globex"}, purpose="invoice-archive"),
        )
    except ContextMismatchError:
        pass
    else:
        raise AssertionError("a wrong context must not open")

    print(reader.inspect(envelope))  # redacted metadata, no key needed
    print("quickstart: ok")


if __name__ == "__main__":
    main()
