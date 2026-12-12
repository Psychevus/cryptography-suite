"""Time the synthetic migration and its controls. Run python -m tools.pq_benchmark."""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable

from cryptography_suite import Policy, Protector
from cryptography_suite.audit.chain import HybridSigningKey
from cryptography_suite.providers.hpke import HpkeRecipientProvider
from tools.pq_migration import (
    PROVIDER,
    fixture,
    migrate,
    verify_migration,
    verify_receipt,
)


def median_ms(operation: Callable[[], object], repeats: int = 21) -> float:
    operation()
    elapsed = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        operation()
        elapsed.append(time.perf_counter_ns() - start)
    return statistics.median(elapsed) / 1e6


def benchmark(size: int) -> None:
    plan, keys, ctx, source = fixture(size)
    signer = HybridSigningKey.generate()
    public = signer.public_key()
    provider = HpkeRecipientProvider(provider_id=PROVIDER)
    provider.add_identity("legacy", keys.old)
    provider.add_recipient("primary", keys.primary.public_key())
    control = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=plan.primary,
        decryption_keys=[plan.old],
    )
    target, sig = migrate(plan, keys, ctx, source, signer)
    operations = (
        lambda: control.rewrap(source, destination_key=plan.primary),
        lambda: migrate(plan, keys, ctx, source, signer),
        lambda: verify_migration(plan, keys, ctx, source, target),
        lambda: verify_receipt(plan, target, sig, public),
    )
    print(size, len(source), len(target), *(f"{median_ms(f):.3f}" for f in operations))


if __name__ == "__main__":
    print("payload_B source_B target_B rewrap_ms migrate_ms recheck_ms receipt_ms")
    for length in (0, 65536, 1048576, 8388608):
        benchmark(length)
