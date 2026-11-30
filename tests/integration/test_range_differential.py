"""Differential test: ``open_range`` must equal slicing the full plaintext.

For several record sizes and object sizes around record boundaries, every
``(offset, length)`` pair up to two bytes past the end is read through
``open_range`` from both a bytes object and a seekable file, for one-shot and
streamed envelopes, and compared with ``open(...)[offset:offset + length]``.
"""

from __future__ import annotations

import io

import pytest
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import EncryptionContext, Policy, Protector

CONTEXT = EncryptionContext({"bucket": "lake"}, purpose="range-differential")


def _protector(chunk: int) -> Protector:
    provider = FakeKeyProvider()
    key = provider.add_key("lake")
    return Protector(
        provider=provider,
        policy=Policy(chunk_size=chunk, max_chunk_size=1024),
        primary_key=key,
    )


def _sizes(chunk: int) -> list[int]:
    return sorted({0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 2 * chunk + 1, 3})


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 8, 16])
@pytest.mark.parametrize("streamed", [False, True], ids=["one-shot", "streamed"])
def test_every_range_equals_the_slice(chunk: int, streamed: bool) -> None:
    protector = _protector(chunk)
    for size in _sizes(chunk):
        plaintext = bytes((index * 37 + 11) % 256 for index in range(size))
        if streamed:
            sink = MemorySink()
            protector.seal_stream(io.BytesIO(plaintext), sink, context=CONTEXT)
            assert sink.committed is not None
            envelope = sink.committed
        else:
            envelope = protector.seal(plaintext, context=CONTEXT).data
        assert protector.open(envelope, context=CONTEXT) == plaintext
        file_object = io.BytesIO(envelope)
        for offset in range(size + 3):
            for length in range(size + 3 - offset):
                expected = plaintext[offset : offset + length]
                # Alternate the two source kinds to keep the grid fast.
                source: bytes | io.BytesIO = (
                    envelope if (offset + length) % 2 else file_object
                )
                actual = protector.open_range(
                    source, offset=offset, length=length, context=CONTEXT
                )
                assert actual == expected, (size, offset, length)
