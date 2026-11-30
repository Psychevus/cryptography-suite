"""A primary key plus an offline escrow key; rotate the primary and rewrap.

    python examples/rotation_and_escrow.py

The "kms" provider here is an HPKE stand-in so the example runs anywhere;
in production it is AwsKmsProvider, GcpKmsProvider, AzureKeyVaultProvider,
or VaultTransitProvider, configured the same way.
"""

from __future__ import annotations

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="payments")


def main() -> None:
    kms = HpkeRecipientProvider(provider_id="example.kms")
    kms.add_identity("payments", generate_private_key())
    escrow_identity = generate_private_key()  # printed, split, and locked away
    escrow = HpkeRecipientProvider(provider_id="example.escrow")
    escrow.add_recipient("break-glass", escrow_identity.public_key())

    protector = Protector(
        providers=[kms, escrow],
        policy=Policy(),
        primary_key=KeyRef("example.kms", "payments"),
        additional_keys=[KeyRef("example.escrow", "break-glass")],
    )
    envelope = protector.seal(b"wire 1,000,000 EUR to ACME", context=CONTEXT)
    before = [key.version for key in protector.inspect(envelope).recipients]

    # Rotate: a new version of the primary key; rewrap moves the envelope to
    # it and keeps the escrow recipient. The records are not touched.
    new_version = kms.add_identity("payments", generate_private_key()).version
    rotated = protector.rewrap(
        envelope, destination_key=KeyRef("example.kms", "payments", new_version)
    )
    after = [key.version for key in protector.inspect(rotated).recipients]
    assert after[0] == new_version and after[0] != before[0] and after[1] == before[1]
    # The one record (5-byte header, 26 bytes of data, 16-byte tag) is the
    # same bytes: only the recipient section changed.
    record = 5 + len(b"wire 1,000,000 EUR to ACME") + 16
    assert rotated.data[-record:] == envelope.data[-record:]
    assert protector.open(rotated, context=CONTEXT) == b"wire 1,000,000 EUR to ACME"

    # Disaster: the key service is gone. The escrow identity alone opens it.
    console = HpkeRecipientProvider(provider_id="example.escrow")
    break_glass = console.add_identity("break-glass", escrow_identity)
    recovery = Protector(provider=console, policy=Policy(), primary_key=break_glass)
    assert recovery.open(rotated, context=CONTEXT) == b"wire 1,000,000 EUR to ACME"
    print("rotation and escrow: ok")


if __name__ == "__main__":
    main()
