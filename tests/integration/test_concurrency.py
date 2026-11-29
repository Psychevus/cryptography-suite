"""One ``Protector`` shared by many threads while keys rotate underneath it.

Services share a single ``Protector`` across request threads, and key
rotation happens while they run. These tests force frequent thread switches
and check that every operation still round-trips, that rotation is observed
without tearing, and that a shared tamper-evident audit chain stays valid.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.audit.chain import AuditChain, verify_audit_chain
from cryptography_suite.providers import ProviderRequest
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

THREADS = 8
ROUNDS = 30
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="concurrency")


@pytest.fixture(autouse=True)
def _frequent_switches() -> Iterator[None]:
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        yield
    finally:
        sys.setswitchinterval(previous)


class _Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write_record(self, line: str) -> None:
        self.lines.append(line)


def test_shared_protector_with_rotation_and_a_shared_audit_chain() -> None:
    provider = HpkeRecipientProvider()
    provider.add_identity("data", generate_private_key())
    escrow = provider.add_identity("escrow", generate_private_key())
    signing_key = ed25519.Ed25519PrivateKey.generate()
    writer = _Lines()
    chain = AuditChain(writer, signing_key, chain_id="test.concurrency")
    protector = Protector(
        provider=provider,
        policy=Policy(chunk_size=16, max_chunk_size=1024),
        primary_key=KeyRef(provider.provider_id, "data"),
        additional_keys=[KeyRef(escrow.provider_id, "escrow")],
        audit_sink=chain,
    )
    start = threading.Barrier(THREADS + 1)
    stop_rotation = threading.Event()
    versions: list[str] = []

    def rotate() -> int:
        start.wait()
        rotations = 0
        while not stop_rotation.is_set():
            key = provider.add_identity("data", generate_private_key())
            assert key.version is not None
            versions.append(key.version)
            rotations += 1
        return rotations

    def work(worker: int) -> int:
        start.wait()
        for round_number in range(ROUNDS):
            plaintext = f"worker {worker} round {round_number} ".encode() * (
                round_number + 1
            )
            envelope = protector.seal(plaintext, context=CONTEXT)
            assert protector.open(envelope, context=CONTEXT) == plaintext
            assert (
                protector.open_range(envelope, offset=3, length=40, context=CONTEXT)
                == plaintext[3:43]
            )
            recipients = protector.inspect(envelope).recipients
            assert [key.key_id for key in recipients] == ["data", "escrow"]
            if round_number % 3 == 0:
                moved = protector.rewrap(
                    envelope, destination_key=KeyRef(provider.provider_id, "data")
                )
                assert protector.open(moved, context=CONTEXT) == plaintext
                assert protector.inspect(moved).recipients[1] == recipients[1]
        return ROUNDS

    with ThreadPoolExecutor(max_workers=THREADS + 1) as pool:
        rotator = pool.submit(rotate)
        workers = [pool.submit(work, number) for number in range(THREADS)]
        completed = sum(future.result(timeout=300) for future in workers)
        stop_rotation.set()
        rotations = rotator.result(timeout=60)

    assert completed == THREADS * ROUNDS
    assert rotations == len(versions) > 0
    assert len(set(versions)) == len(versions)
    # Every operation's audit record landed in one unbroken signed chain.
    end = verify_audit_chain(
        writer.lines,
        signing_key.public_key(),
        chain_id="test.concurrency",
        expected_end=chain.checkpoint(),
    )
    assert end.sequence == len(writer.lines) > THREADS * ROUNDS


def test_provider_registration_races_never_lose_or_downgrade_keys() -> None:
    provider = HpkeRecipientProvider()
    identities = [generate_private_key() for _ in range(THREADS)]
    start = threading.Barrier(THREADS * 2)

    def add_public(index: int) -> KeyRef:
        start.wait()
        return provider.add_recipient("shared", identities[index].public_key())

    def add_private(index: int) -> KeyRef:
        start.wait()
        return provider.add_identity("shared", identities[index])

    with ThreadPoolExecutor(max_workers=THREADS * 2) as pool:
        futures = [pool.submit(add_public, index) for index in range(THREADS)]
        futures += [pool.submit(add_private, index) for index in range(THREADS)]
        references = {future.result(timeout=60) for future in futures}

    assert len(references) == THREADS
    # Whichever registration won each race, the private key is never lost.
    request = ProviderRequest(deadline=None, cancel=None, operation_id="op_race")
    for reference in references:
        description = provider.describe_key(reference, request=request)
        assert len(description.capabilities) == 2
