"""Seal a large file to disk atomically, read a range, and restore it.

python examples/streaming_and_ranges.py
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)
from cryptography_suite.streaming import file_sink

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="ledger")


def main() -> None:
    provider = HpkeRecipientProvider()
    key = provider.add_identity("ledger", generate_private_key())
    policy = Policy(chunk_size=1024 * 1024)
    protector = Protector(provider=provider, policy=policy, primary_key=key)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        original = os.urandom(20 * 1024 * 1024)
        (root / "ledger.bin").write_bytes(original)

        # The sealed file appears only once its last record is written; a
        # failure leaves no file behind.
        with open(root / "ledger.bin", "rb") as source:
            protector.seal_stream(
                source,
                file_sink(
                    output_root=root,
                    relative_destination="ledger.cse",
                    policy=policy,
                    source=source,
                ),
                context=CONTEXT,
            )

        # Read 64 KiB from the middle: only the records that cover it are
        # read and authenticated.
        offset = 7 * 1024 * 1024 + 123
        with open(root / "ledger.cse", "rb") as sealed:
            page = protector.open_range(
                sealed, offset=offset, length=65_536, context=CONTEXT
            )
        assert page == original[offset : offset + 65_536]

        # Restore the whole file, again atomically.
        with open(root / "ledger.cse", "rb") as sealed:
            metadata = protector.open_stream(
                sealed,
                file_sink(
                    output_root=root,
                    relative_destination="restored.bin",
                    policy=policy,
                    source=sealed,
                ),
                context=CONTEXT,
            )
        assert (root / "restored.bin").read_bytes() == original
        print(f"{metadata.chunk_count} records, {metadata.authentication_status}")
    print("streaming and ranges: ok")


if __name__ == "__main__":
    main()
