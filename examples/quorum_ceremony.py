"""Two of three custodians recover an envelope; no private key moves.

    python examples/quorum_ceremony.py

Every message between the coordinator and the custodians is JSON text, so in
practice it travels over email, a ticket, or a USB stick.
"""

from __future__ import annotations

from cryptography_suite import (
    EncryptionContext,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)
from cryptography_suite.providers.quorum import (
    DEFAULT_PROVIDER_ID,
    QuorumRecipientProvider,
    RecoveryCeremony,
    release_share,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="board-minutes")


def main() -> None:
    cfo, ciso, counsel = (generate_private_key() for _ in range(3))
    publics = [cfo.public_key(), ciso.public_key(), counsel.public_key()]

    # Sealing: a primary key and the board quorum as an extra recipient.
    primary = HpkeRecipientProvider(provider_id="example.kms")
    primary_key = primary.add_identity("minutes", generate_private_key())
    board = QuorumRecipientProvider()
    board.add_quorum("board", publics, threshold=2)
    sealer = Protector(
        providers=[primary, board],
        policy=Policy(),
        primary_key=primary_key,
        additional_keys=[KeyRef(DEFAULT_PROVIDER_ID, "board")],
    )
    envelope = sealer.seal(b"board minutes, 2026-11-30", context=CONTEXT)

    # Recovery: the coordinator holds only public keys and a ceremony.
    ceremony = RecoveryCeremony()
    coordinator = QuorumRecipientProvider(ceremony=ceremony)
    key = coordinator.add_quorum("board", publics, threshold=2)
    reader = Protector(provider=coordinator, policy=Policy(), primary_key=key)
    try:
        reader.open(envelope, context=CONTEXT)
    except ProviderError:
        pass  # not enough shares yet: requests are now waiting
    requests = {request.index: request.to_json() for request in ceremony.requests()}

    # Two custodians act on their own machines and send back JSON.
    # Custodians verify the fingerprint they were told by a trusted channel.
    fingerprint = ceremony.fingerprint
    ceremony.accept(release_share(requests[1], cfo, coordinator=fingerprint))
    ceremony.accept(release_share(requests[3], counsel, coordinator=fingerprint))

    assert reader.open(envelope, context=CONTEXT) == b"board minutes, 2026-11-30"
    assert ceremony.rejected == ()  # every release was consistent
    ceremony.close()  # wipe the released shares
    print("quorum ceremony: ok")


if __name__ == "__main__":
    main()
