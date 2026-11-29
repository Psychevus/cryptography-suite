"""Distributed quorum recovery (RFC-0025): no private key leaves its custodian.

The coordinator holds only public keys and an ephemeral ceremony key. Each
custodian receives a JSON request, decrypts only their own share with their
own key, and returns it re-encrypted to the ceremony. These tests play every
party, pass only JSON text between them, and tamper with every message.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import quorum as quorum_module
from cryptography_suite.providers.hpke import (
    HpkeKem,
    PrivateKey,
    generate_private_key,
    post_quantum_available,
)
from cryptography_suite.providers.quorum import (
    DEFAULT_PROVIDER_ID,
    QuorumRecipientProvider,
    RecoveryCeremony,
    ShareRequest,
    release_share,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="board-recovery")
SECRET = b"the board's sealed minutes"


def _custodians() -> list[PrivateKey]:
    kems = [HpkeKem.X25519, HpkeKem.P384, HpkeKem.X25519]
    if post_quantum_available():
        kems[2] = HpkeKem.MLKEM768_X25519
    return [generate_private_key(kem) for kem in kems]


def _sealed(custodians: list[PrivateKey]) -> tuple[bytes, KeyRef]:
    kms = FakeKeyProvider("test.kms")
    sealer = QuorumRecipientProvider()
    escrow = sealer.add_quorum(
        "board", [custodian.public_key() for custodian in custodians], threshold=2
    )
    protector = Protector(
        providers=[kms, sealer],
        policy=Policy(),
        primary_key=kms.add_key("data"),
        additional_keys=[KeyRef(DEFAULT_PROVIDER_ID, "board")],
    )
    return protector.seal(SECRET, context=CONTEXT).data, escrow


def _coordinator(
    custodians: list[PrivateKey], ceremony: RecoveryCeremony
) -> tuple[Protector, QuorumRecipientProvider]:
    provider = QuorumRecipientProvider(ceremony=ceremony)
    key = provider.add_quorum(
        "board", [custodian.public_key() for custodian in custodians], threshold=2
    )
    return Protector(provider=provider, policy=Policy(), primary_key=key), provider


def _first_attempt(reader: Protector, envelope: bytes) -> None:
    with pytest.raises(ProviderError) as pending:
        reader.open(envelope, context=CONTEXT)
    assert pending.value.code is ErrorCode.CAPABILITY_UNSUPPORTED


def _request_for(ceremony: RecoveryCeremony, index: int) -> str:
    (request,) = [item for item in ceremony.requests() if item.index == index + 1]
    return request.to_json()


def test_two_of_three_custodians_recover_without_sharing_keys() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)

    _first_attempt(reader, envelope)
    requests = ceremony.requests()
    assert sorted(request.index for request in requests) == [1, 2, 3]
    assert "share_ciphertext" not in repr(requests[0])
    # A retry before any release asks no one twice.
    _first_attempt(reader, envelope)
    assert len(ceremony.requests()) == 3

    # Custodians 1 and 3 each act alone, on their own machine, with text.
    for index in (0, 2):
        response = release_share(_request_for(ceremony, index), custodians[index])
        accepted = ceremony.accept(response)
        assert accepted.index == index + 1
        assert (
            accepted.custodian
            == requests[[r.index for r in requests].index(index + 1)].custodian
        )
    assert reader.open(envelope, context=CONTEXT) == SECRET
    assert repr(ceremony) == "RecoveryCeremony(requests=3, released_shares=2)"
    expected_kem = "mlkem768-x25519" if post_quantum_available() else "x25519"
    assert ceremony.public_key.startswith(f"cs4hpke1-{expected_kem}:")

    ceremony.close()
    assert repr(ceremony) == "RecoveryCeremony(requests=0, released_shares=0)"
    _first_attempt(reader, envelope)  # released shares are gone
    assert len(ceremony.requests()) == 3


def test_local_identities_and_releases_combine() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, provider = _coordinator(custodians, ceremony)
    provider.add_custodian_identity(custodians[0])  # present in the room
    _first_attempt(reader, envelope)
    assert sorted(request.index for request in ceremony.requests()) == [2, 3]
    ceremony.accept(release_share(_request_for(ceremony, 2), custodians[2]))
    assert reader.open(envelope, context=CONTEXT) == SECRET

    # More releases than needed are fine; only the threshold is used.
    everyone = RecoveryCeremony()
    reader, _ = _coordinator(custodians, everyone)
    _first_attempt(reader, envelope)
    for index in range(3):
        everyone.accept(release_share(_request_for(everyone, index), custodians[index]))
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_a_corrupted_release_is_caught_by_the_integrity_tag() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    for index in (0, 1):
        ceremony.accept(release_share(_request_for(ceremony, index), custodians[index]))
    (shares,) = ceremony._shares.values()
    shares[0][0] ^= 0x01
    with pytest.raises(AuthenticationError):
        reader.open(envelope, context=CONTEXT)


def test_custodians_refuse_requests_that_are_not_theirs_or_were_altered() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    text = _request_for(ceremony, 0)
    with pytest.raises(ValueError):
        release_share(text, custodians[1])
    document = json.loads(text)
    for field, value in (
        ("binding_digest", "0" * 64),  # a different envelope
        ("version", "q2of3-other"),  # a different quorum
        ("index", 2),  # a different position
        (
            "share_ciphertext",
            base64.b64encode(b"\x00" * 80).decode(),
        ),
    ):
        altered = json.dumps({**document, field: value})
        with pytest.raises(AuthenticationError):
            release_share(altered, custodians[0])
    with pytest.raises(TypeError):
        release_share(text, object())  # type: ignore[arg-type]
    bad_key = json.dumps({**document, "coordinator_key": "cs4hpke1-x25519:AA"})
    with pytest.raises(ValueError):
        release_share(bad_key, custodians[0])


def _mutations(document: dict[str, Any]) -> list[dict[str, Any] | str]:
    def changed(**fields: Any) -> dict[str, Any]:
        return {**document, **fields}

    without_index = {key: value for key, value in document.items() if key != "index"}
    return [
        changed(schema="cs-quorum-share-request/2"),
        changed(request_id="not-hex"),
        changed(binding_digest="xyz"),
        changed(index=0),
        changed(index=17),
        changed(index="1"),
        changed(algorithm="aws-kms-symmetric-default"),
        changed(custodian=""),
        changed(coordinator_key=7),
        changed(provider_id="Not Valid"),
        changed(provider_id=7),
        changed(share_ciphertext="not base64!"),
        changed(share_ciphertext=""),
        changed(share_ciphertext="A" * 20_000),
        changed(extra=True),
        without_index,
        "[1, 2]",
        "not json",
        "x" * 70_000,
    ]


def test_requests_are_strictly_validated() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    request = ceremony.requests()[0]
    assert ShareRequest.from_json(request.to_json()) == request
    for mutation in _mutations(json.loads(request.to_json())):
        text = mutation if isinstance(mutation, str) else json.dumps(mutation)
        with pytest.raises(ValueError):
            ShareRequest.from_json(text)
    with pytest.raises(TypeError):
        ShareRequest.from_json(b"{}")  # type: ignore[arg-type]


def test_coordinators_refuse_responses_that_do_not_match() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    response = json.loads(release_share(_request_for(ceremony, 0), custodians[0]))
    release = bytearray(base64.b64decode(response["release"]))
    release[-1] ^= 0x01
    with pytest.raises(AuthenticationError):
        ceremony.accept(
            json.dumps({**response, "release": base64.b64encode(release).decode()})
        )
    # A release made for one request cannot answer another.
    other_id = _request_for_id(ceremony, 1)
    with pytest.raises(AuthenticationError):
        ceremony.accept(json.dumps({**response, "request_id": other_id}))
    for text in (
        json.dumps({**response, "request_id": "0" * 32}),
        json.dumps({**response, "schema": "other"}),
        json.dumps({**response, "release": "!!"}),
        json.dumps({key: value for key, value in response.items() if key != "release"}),
        "not json",
    ):
        with pytest.raises(ValueError):
            ceremony.accept(text)
    with pytest.raises(TypeError):
        ceremony.accept(None)  # type: ignore[arg-type]


def _request_for_id(ceremony: RecoveryCeremony, index: int) -> str:
    (request,) = [item for item in ceremony.requests() if item.index == index + 1]
    return request.request_id


def test_classical_ceremony_keys_without_ml_kem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(quorum_module, "post_quantum_available", lambda: False)
    custodians = [generate_private_key() for _ in range(3)]
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    assert ceremony.public_key.startswith("cs4hpke1-x25519:")
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    for index in (1, 2):
        ceremony.accept(release_share(_request_for(ceremony, index), custodians[index]))
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_provider_construction_is_validated() -> None:
    with pytest.raises(TypeError):
        QuorumRecipientProvider(ceremony=object())  # type: ignore[arg-type]
