"""Distributed quorum recovery (RFC-0025): no private key leaves its custodian.

The coordinator holds only public keys and an ephemeral ceremony key. Each
custodian receives a JSON request, decrypts only their own share with their
own key, and returns it re-encrypted to the ceremony. These tests play every
party, pass only JSON text between them, and tamper with every message.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace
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
    key_version,
    post_quantum_available,
)
from cryptography_suite.providers.quorum import (
    DEFAULT_PROVIDER_ID,
    RESPONSE_SCHEMA,
    QuorumRecipientProvider,
    RecoveryCeremony,
    ShareRequest,
    combine_shares,
    release_share,
    split_secret,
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
        response = release_share(
            _request_for(ceremony, index),
            custodians[index],
            coordinator=ceremony.fingerprint,
        )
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
    ceremony.accept(
        release_share(
            _request_for(ceremony, 2), custodians[2], coordinator=ceremony.fingerprint
        )
    )
    assert reader.open(envelope, context=CONTEXT) == SECRET

    # More releases than needed are fine; only the threshold is used.
    everyone = RecoveryCeremony()
    reader, _ = _coordinator(custodians, everyone)
    _first_attempt(reader, envelope)
    for index in range(3):
        everyone.accept(
            release_share(
                _request_for(everyone, index),
                custodians[index],
                coordinator=everyone.fingerprint,
            )
        )
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_a_corrupted_release_is_caught_by_the_integrity_tag() -> None:
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    for index in (0, 1):
        ceremony.accept(
            release_share(
                _request_for(ceremony, index),
                custodians[index],
                coordinator=ceremony.fingerprint,
            )
        )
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
    fingerprint = ceremony.fingerprint
    with pytest.raises(ValueError):
        release_share(text, custodians[1], coordinator=fingerprint)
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
            release_share(altered, custodians[0], coordinator=fingerprint)
    with pytest.raises(TypeError):
        release_share(text, object(), coordinator=fingerprint)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        release_share(text, custodians[0], coordinator=None)  # type: ignore[arg-type]
    bad_key = json.dumps({**document, "coordinator_key": "cs4hpke1-x25519:AA"})
    with pytest.raises(ValueError):
        release_share(bad_key, custodians[0], coordinator=fingerprint)


def _mutations(document: dict[str, Any]) -> list[dict[str, Any] | str]:
    def changed(**fields: Any) -> dict[str, Any]:
        return {**document, **fields}

    without_index = {key: value for key, value in document.items() if key != "index"}
    return [
        changed(schema="cs-quorum-share-request/1"),
        changed(token_ciphertext=""),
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
    response = json.loads(
        release_share(
            _request_for(ceremony, 0), custodians[0], coordinator=ceremony.fingerprint
        )
    )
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
        json.dumps({**response, "mac": "!!"}),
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
        ceremony.accept(
            release_share(
                _request_for(ceremony, index),
                custodians[index],
                coordinator=ceremony.fingerprint,
            )
        )
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_provider_construction_is_validated() -> None:
    with pytest.raises(TypeError):
        QuorumRecipientProvider(ceremony=object())  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# RFC-0031 (security audit, F-4): one dishonest custodian cannot block
# recovery, and is named.


def _five_custodians() -> list[PrivateKey]:
    return [generate_private_key(HpkeKem.X25519) for _ in range(5)]


def _sealed_three_of_five(custodians: list[PrivateKey]) -> bytes:
    kms = FakeKeyProvider("test.kms")
    sealer = QuorumRecipientProvider()
    sealer.add_quorum(
        "board", [custodian.public_key() for custodian in custodians], threshold=3
    )
    return (
        Protector(
            providers=[kms, sealer],
            policy=Policy(),
            primary_key=kms.add_key("data"),
            additional_keys=[KeyRef(DEFAULT_PROVIDER_ID, "board")],
        )
        .seal(SECRET, context=CONTEXT)
        .data
    )


def _three_of_five_coordinator(
    custodians: list[PrivateKey], ceremony: RecoveryCeremony
) -> tuple[Protector, QuorumRecipientProvider]:
    provider = QuorumRecipientProvider(ceremony=ceremony)
    key = provider.add_quorum(
        "board", [custodian.public_key() for custodian in custodians], threshold=3
    )
    return Protector(provider=provider, policy=Policy(), primary_key=key), provider


def _release(ceremony: RecoveryCeremony, custodians: list[PrivateKey], i: int) -> None:
    ceremony.accept(
        release_share(
            _request_for(ceremony, i), custodians[i], coordinator=ceremony.fingerprint
        )
    )


def _corrupt(
    ceremony: RecoveryCeremony, index: int, *, length: int | None = None
) -> None:
    """What a dishonest custodian's release looks like once decrypted."""
    (shares,) = ceremony._shares.values()
    if length is None:
        shares[index][0] ^= 0x01
    else:
        shares[index] = bytearray(length)


def test_a_dishonest_release_is_outvoted_and_named() -> None:
    custodians = _five_custodians()
    envelope = _sealed_three_of_five(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _three_of_five_coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    for index in (0, 1, 2):
        _release(ceremony, custodians, index)
    _corrupt(ceremony, 1)
    # Three releases, one dishonest: no combination verifies.
    with pytest.raises(AuthenticationError):
        reader.open(envelope, context=CONTEXT)
    assert not ceremony.rejected
    # A fourth honest release outvotes it, and the dishonest one is named.
    _release(ceremony, custodians, 3)
    assert reader.open(envelope, context=CONTEXT) == SECRET
    (rejected,) = ceremony.rejected
    assert rejected.index == 2
    assert rejected.custodian == key_version(custodians[1].public_key())
    (shares,) = ceremony._shares.values()
    assert sorted(shares) == [0, 2, 3]
    # Recovery keeps working without it.
    assert reader.open(envelope, context=CONTEXT) == SECRET
    ceremony.close()
    assert ceremony.rejected == ()


def test_a_release_of_the_wrong_length_is_skipped_and_named() -> None:
    custodians = _five_custodians()
    envelope = _sealed_three_of_five(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _three_of_five_coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    for index in (0, 1, 2, 3):
        _release(ceremony, custodians, index)
    _corrupt(ceremony, 0, length=31)
    assert reader.open(envelope, context=CONTEXT) == SECRET
    assert [request.index for request in ceremony.rejected] == [1]


def test_releases_beside_enough_local_custodians_are_checked() -> None:
    custodians = _five_custodians()
    envelope = _sealed_three_of_five(custodians)
    ceremony = RecoveryCeremony()
    reader, provider = _three_of_five_coordinator(custodians, ceremony)
    for index in (0, 1):
        provider.add_custodian_identity(custodians[index])
    _first_attempt(reader, envelope)
    # Only the absent custodians are asked; both answer, one dishonestly.
    assert sorted(request.index for request in ceremony.requests()) == [3, 4, 5]
    for index in (2, 3):
        _release(ceremony, custodians, index)
    _corrupt(ceremony, 3)
    assert reader.open(envelope, context=CONTEXT) == SECRET
    assert [request.index for request in ceremony.rejected] == [4]

    # Enough local custodians: their shares are authenticated, so a wrong
    # tag is final and not a search.
    for index in (2,):
        provider.add_custodian_identity(custodians[index])
    assert reader.open(envelope, context=CONTEXT) == SECRET


def test_interpolation_reproduces_every_share() -> None:
    secret = bytes(range(32))
    shares = split_secret(secret, threshold=3, count=5)
    points = [(index + 1, shares[index]) for index in (0, 2, 4)]
    assert combine_shares(points) == secret
    for index in range(5):
        assert quorum_module._interpolate(points, index + 1) == shares[index]


def test_rejecting_after_close_is_a_no_op() -> None:
    """A release can be withdrawn by close() between recovery and its audit."""
    ceremony = RecoveryCeremony()
    ceremony._reject(("p", "k", "v", "0" * 64), 0)
    assert ceremony.rejected == ()


def test_quorum_limits_at_their_boundaries() -> None:
    """RFC-0031: every quorum bound is inclusive and exact."""
    secret = bytes(range(32))
    for threshold, count in ((2, 2), (16, 16), (2, 16)):
        shares = split_secret(secret, threshold=threshold, count=count)
        points = [(index + 1, shares[index]) for index in range(threshold)]
        assert combine_shares(points) == secret
    for threshold, count in ((1, 2), (3, 2), (2, 17)):
        with pytest.raises(ValueError):
            split_secret(secret, threshold=threshold, count=count)
    assert len(combine_shares([(1, b"\x01"), (255, b"\x02")])) == 1
    for bad in (0, 256):
        with pytest.raises(ValueError):
            combine_shares([(1, b"\x01"), (bad, b"\x02")])

    keys = [generate_private_key(HpkeKem.X25519).public_key() for _ in range(17)]
    provider = QuorumRecipientProvider()
    provider.add_quorum("widest", keys[:16], threshold=16)
    provider.add_quorum("smallest", keys[:2], threshold=2)
    for custodians, threshold in ((keys, 2), (keys[:3], 1), (keys[:2], 3)):
        with pytest.raises(ValueError):
            provider.add_quorum("refused", custodians, threshold=threshold)


def test_ceremony_messages_at_their_boundaries() -> None:
    """RFC-0031: message, release, and request bounds from both sides."""
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    text = _request_for(ceremony, 0)
    request = ShareRequest.from_json(text)

    # Up to 64 KiB of message text is read, whitespace included.
    padded = text + " " * (quorum_module._MAX_MESSAGE_BYTES - len(text))
    assert ShareRequest.from_json(padded) == request
    with pytest.raises(ValueError):
        ShareRequest.from_json(padded + " ")

    # A release carries 1 to 8,192 bytes; within that, a forged one fails
    # authentication, and beyond it, it is refused unread.
    def release(size: int) -> str:
        payload = base64.b64encode(bytes(size)).decode()
        return json.dumps(
            {
                "schema": RESPONSE_SCHEMA,
                "request_id": request.request_id,
                "release": payload,
                "mac": base64.b64encode(bytes(32)).decode(),
            }
        )

    for size in (1, 8192):
        with pytest.raises(AuthenticationError):
            ceremony.accept(release(size))
    with pytest.raises(ValueError):
        ceremony.accept(release(8193))

    # Request fields: index 1..16, custodian 1..256 characters, and a share
    # ciphertext of 1..8,192 bytes.
    for valid in (
        {"index": 1},
        {"index": 16},
        {"custodian": "c"},
        {"custodian": "c" * 256},
        {"share_ciphertext": b"x"},
        {"share_ciphertext": b"x" * 8192},
    ):
        replace(request, **valid)
    for invalid in (
        {"index": 0},
        {"index": 17},
        {"custodian": ""},
        {"custodian": "c" * 257},
        {"share_ciphertext": b""},
        {"share_ciphertext": b"x" * 8193},
    ):
        with pytest.raises(ValueError):
            replace(request, **invalid)


# ---------------------------------------------------------------------------
# Blind review (RFC-0035): PROV-2 and PROV-3. Requests and responses travel
# over channels nobody has to trust.


def _forged_response(request: ShareRequest, share: bytes, attacker_key: str) -> str:
    """A release anyone could make: encrypted to the ceremony, but no token."""
    from cryptography_suite._internal.secrets import SecretBytes
    from cryptography_suite.providers.hpke import (
        HpkeRecipientProvider,
        load_public_key_text,
    )

    releases = HpkeRecipientProvider(provider_id=quorum_module._RELEASE_PROVIDER_ID)
    reference = releases.add_recipient(
        "coordinator", load_public_key_text(attacker_key)
    )
    with SecretBytes(share) as secret:
        wrapped = releases.wrap_data_key(
            secret,
            key=reference,
            binding=request._release_binding(),
            request=quorum_module._LOCAL,
        )
    return json.dumps(
        {
            "schema": RESPONSE_SCHEMA,
            "request_id": request.request_id,
            "release": base64.b64encode(wrapped.opaque_bytes).decode(),
            "mac": base64.b64encode(bytes(32)).decode(),
        }
    )


def test_custodians_release_only_to_the_coordinator_they_were_told() -> None:
    """PROV-2: a request naming another coordinator key collects nothing."""
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    attacker = RecoveryCeremony()
    for index in range(3):
        document = json.loads(_request_for(ceremony, index))
        swapped = json.dumps({**document, "coordinator_key": attacker.public_key})
        # The custodian was told the real ceremony's fingerprint.
        with pytest.raises(ValueError, match="another coordinator"):
            release_share(swapped, custodians[index], coordinator=ceremony.fingerprint)
        # Told the attacker's fingerprint instead, the swapped request still
        # fails: its token was bound to the real coordinator's key.
        with pytest.raises(AuthenticationError):
            release_share(swapped, custodians[index], coordinator=attacker.fingerprint)
    from cryptography_suite.providers.hpke import load_public_key_text

    assert ceremony.fingerprint == key_version(
        load_public_key_text(ceremony.public_key)
    )
    assert ceremony.fingerprint != attacker.fingerprint


def test_only_the_custodian_can_answer_a_request() -> None:
    """PROV-3: forged releases are refused, never replace one, and blame no one."""
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    requests = {request.index - 1: request for request in ceremony.requests()}
    # Anyone holding the requests and the public ceremony key can encrypt a
    # release, but cannot make its MAC.
    for index in range(3):
        with pytest.raises(AuthenticationError):
            ceremony.accept(
                _forged_response(requests[index], bytes(32), ceremony.public_key)
            )
    assert repr(ceremony).endswith("released_shares=0)")
    # Honest releases arrive; a later forgery for the same index is refused
    # before it can replace one.
    for index in (0, 1):
        ceremony.accept(
            release_share(
                requests[index].to_json(),
                custodians[index],
                coordinator=ceremony.fingerprint,
            )
        )
        with pytest.raises(AuthenticationError):
            ceremony.accept(
                _forged_response(requests[index], bytes(32), ceremony.public_key)
            )
    # A custodian answering twice is refused too: the first release stands.
    again = release_share(
        requests[0].to_json(), custodians[0], coordinator=ceremony.fingerprint
    )
    with pytest.raises(ValueError, match="already released"):
        ceremony.accept(again)
    assert reader.open(envelope, context=CONTEXT) == SECRET
    assert ceremony.rejected == ()


def test_a_release_racing_a_duplicate_keeps_the_first() -> None:
    """The store itself never replaces a release, even between two checks."""
    custodians = _custodians()
    envelope, _ = _sealed(custodians)
    ceremony = RecoveryCeremony()
    reader, _ = _coordinator(custodians, ceremony)
    _first_attempt(reader, envelope)
    first = release_share(
        _request_for(ceremony, 0), custodians[0], coordinator=ceremony.fingerprint
    )
    second = release_share(
        _request_for(ceremony, 0), custodians[0], coordinator=ceremony.fingerprint
    )
    original = ceremony._releases.unwrap_data_key

    def late_first(*args: Any, **kwargs: Any) -> Any:
        # The first release lands after the second one passed its check.
        ceremony._releases.unwrap_data_key = original  # type: ignore[method-assign]
        ceremony.accept(first)
        return original(*args, **kwargs)

    ceremony._releases.unwrap_data_key = late_first  # type: ignore[method-assign]
    with pytest.raises(ValueError, match="already released"):
        ceremony.accept(second)
    (shares,) = ceremony._shares.values()
    assert sorted(shares) == [0]
