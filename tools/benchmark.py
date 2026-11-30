#!/usr/bin/env python3
"""Measure the SDK's throughput and latency on this machine.

    python tools/benchmark.py                 # full run, Markdown table
    python tools/benchmark.py --json out.json # also write the raw results
    python tools/benchmark.py --quick         # tiny sizes, for CI smoke tests

Everything runs in process with local keys, so the numbers isolate the SDK
and its cryptography from any network. One scenario adds a simulated
key-service round trip to show what hierarchical keys (RFC-0026) save. Each
figure is the median of several repetitions after a warm-up.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric import ec

from cryptography_suite import (
    EncryptionContext,
    KeyRef,
    Policy,
    Protector,
    cose,
)
from cryptography_suite.providers import (
    KeyDescription,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers.hierarchical import (
    HierarchicalKeyProvider,
    InMemoryBranchKeyStore,
)
from cryptography_suite.providers.hpke import (
    HpkeKem,
    HpkeRecipientProvider,
    generate_private_key,
)

CONTEXT = EncryptionContext({"tenant": "bench"}, purpose="benchmark")
MIB = 1024 * 1024


@dataclass(frozen=True)
class Result:
    scenario: str
    size: int
    seconds: float
    operations: int

    @property
    def per_operation_ms(self) -> float:
        return self.seconds / self.operations * 1000

    @property
    def mib_per_second(self) -> float:
        return self.size * self.operations / MIB / self.seconds if self.size else 0.0


def _measure(
    scenario: str, size: int, operation: Callable[[], object], *, repeat: int
) -> Result:
    operation()  # warm-up
    timings = []
    for _ in range(repeat):
        started = time.perf_counter()
        operation()
        timings.append(time.perf_counter() - started)
    return Result(scenario, size, statistics.median(timings), 1)


class SlowRoot(HpkeRecipientProvider):
    """An HPKE provider that waits like a remote key service per call."""

    def __init__(self, delay: float) -> None:
        super().__init__(provider_id="bench.kms")
        self.delay = delay
        self.calls = 0

    def wrap_data_key(self, *args: Any, **kwargs: Any) -> WrappedKey:
        self.calls += 1
        time.sleep(self.delay)
        return super().wrap_data_key(*args, **kwargs)

    def unwrap_data_key(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        time.sleep(self.delay)
        return super().unwrap_data_key(*args, **kwargs)

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        return super().describe_key(key, request=request)


def _hpke_protector(kem: HpkeKem, chunk: int = 64 * 1024) -> Protector:
    provider = HpkeRecipientProvider(provider_id="bench.hpke")
    key = provider.add_identity("archive", generate_private_key(kem))
    return Protector(
        provider=provider,
        policy=Policy(chunk_size=chunk, max_plaintext_bytes=64 * MIB),
        primary_key=key,
    )


def run(quick: bool) -> list[Result]:
    results: list[Result] = []
    repeat = 3 if quick else 7
    sizes = [1024, 64 * 1024] if quick else [1024, 64 * 1024, MIB, 16 * MIB]
    protector = _hpke_protector(HpkeKem.X25519)
    for size in sizes:
        data = os.urandom(size)
        sealed = protector.seal(data, context=CONTEXT)
        results.append(
            _measure(
                "seal (X25519 HPKE recipient)",
                size,
                partial(protector.seal, data, context=CONTEXT),
                repeat=repeat,
            )
        )
        results.append(
            _measure(
                "open (X25519 HPKE recipient)",
                size,
                partial(protector.open, sealed, context=CONTEXT),
                repeat=repeat,
            )
        )

    hybrid = (
        _hpke_protector(HpkeKem.MLKEM768_X25519) if backend.mlkem_supported() else None
    )
    if hybrid is not None:
        sealed = hybrid.seal(b"x" * 1024, context=CONTEXT)
        results.append(
            _measure(
                "seal (ML-KEM-768 + X25519 recipient)",
                1024,
                lambda: hybrid.seal(b"x" * 1024, context=CONTEXT),
                repeat=repeat,
            )
        )
        results.append(
            _measure(
                "open (ML-KEM-768 + X25519 recipient)",
                1024,
                lambda: hybrid.open(sealed, context=CONTEXT),
                repeat=repeat,
            )
        )

    stream_size = 4 * MIB if quick else 256 * MIB
    payload = os.urandom(stream_size)

    class Discard:
        max_write_size = 4 * MIB

        def write(self, chunk: bytes) -> None:
            pass

        def commit(self) -> None:
            pass

        def abort(self) -> None:
            pass

    results.append(
        _measure(
            "seal_stream (1 MiB records)",
            stream_size,
            lambda: _hpke_protector(HpkeKem.X25519, MIB).seal_stream(
                io.BytesIO(payload), Discard(), context=CONTEXT
            ),
            repeat=max(1, repeat // 3),
        )
    )

    big = protector.seal(os.urandom(4 * MIB if quick else 64 * MIB), context=CONTEXT)
    results.append(
        _measure(
            "open_range (4 KiB from the middle)",
            4096,
            lambda: protector.open_range(
                big, offset=len(big.data) // 3, length=4096, context=CONTEXT
            ),
            repeat=repeat,
        )
    )

    # Hierarchical keys: a simulated 10 ms key-service round trip.
    delay = 0.002 if quick else 0.010
    envelopes = 20 if quick else 200
    direct_root = SlowRoot(delay)
    direct_key = direct_root.add_identity("root", generate_private_key(HpkeKem.X25519))
    direct = Protector(provider=direct_root, policy=Policy(), primary_key=direct_key)
    branch_root = SlowRoot(delay)
    root_key = branch_root.add_identity("root", generate_private_key(HpkeKem.X25519))
    branches = HierarchicalKeyProvider(
        store=InMemoryBranchKeyStore(), root=branch_root, root_key=root_key
    )
    tenant = branches.create_branch_key("tenant")
    hierarchical = Protector(providers=[branches], policy=Policy(), primary_key=tenant)

    def many(target: Protector) -> None:
        for _ in range(envelopes):
            target.open(target.seal(b"record", context=CONTEXT), context=CONTEXT)

    for name, target in (
        ("direct key service", direct),
        ("hierarchical branch key", hierarchical),
    ):
        started = time.perf_counter()
        many(target)
        seconds = time.perf_counter() - started
        results.append(
            Result(
                f"seal+open, {delay * 1000:.0f} ms key service ({name})",
                0,
                seconds,
                envelopes,
            )
        )

    p256 = ec.generate_private_key(ec.SECP256R1())
    message = cose.encrypt0(
        b"x" * 1024, p256.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_0
    )
    results.append(
        _measure(
            "COSE-HPKE encrypt0 (HPKE-0)",
            1024,
            lambda: cose.encrypt0(
                b"x" * 1024, p256.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_0
            ),
            repeat=repeat,
        )
    )
    results.append(
        _measure(
            "COSE-HPKE decrypt0 (HPKE-0)",
            1024,
            lambda: cose.decrypt0(message, p256),
            repeat=repeat,
        )
    )
    return results


def _size(size: int) -> str:
    if size >= MIB:
        return f"{size // MIB} MiB"
    if size >= 1024:
        return f"{size // 1024} KiB"
    return "-" if size == 0 else f"{size} B"


def table(results: list[Result]) -> str:
    lines = [
        "| Scenario | Size | Per operation | Throughput |",
        "| --- | ---: | ---: | ---: |",
    ]
    for item in results:
        throughput = (
            f"{item.mib_per_second:,.0f} MiB/s" if item.size >= 64 * 1024 else "-"
        )
        lines.append(
            f"| {item.scenario} | {_size(item.size)} | "
            f"{item.per_operation_ms:,.3f} ms | {throughput} |"
        )
    return "\n".join(lines)


def environment() -> dict[str, str]:
    return {
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "machine": f"{platform.system()} {platform.machine()}",
        "processor": platform.processor() or "unknown",
        "cpus": str(os.cpu_count()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--json", type=Path)
    arguments = parser.parse_args(argv)
    results = run(arguments.quick)
    info = environment()
    print(", ".join(f"{key}: {value}" for key, value in info.items()))
    print()
    print(table(results))
    if arguments.json is not None:
        arguments.json.write_text(
            json.dumps(
                {
                    "environment": info,
                    "results": [
                        {
                            "scenario": item.scenario,
                            "size": item.size,
                            "per_operation_ms": item.per_operation_ms,
                            "mib_per_second": item.mib_per_second,
                        }
                        for item in results
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
