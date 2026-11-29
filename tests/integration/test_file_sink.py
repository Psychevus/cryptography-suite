"""The public file sink applies policy overwrite gates and input identity."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
)
from cryptography_suite.streaming import TransactionalSink, file_sink

CONTEXT = EncryptionContext(purpose="file-sink-test")


def _protector(policy: Policy) -> Protector:
    provider = FakeKeyProvider()
    provider.add_key("files")
    return Protector(
        provider=provider,
        policy=policy,
        primary_key=KeyRef(provider.provider_id, "files"),
    )


def test_seal_and_open_files_end_to_end(tmp_path: Path) -> None:
    policy = Policy(chunk_size=256)
    protector = _protector(policy)
    plaintext = b"row,amount\n" + b"acme,100\n" * 500
    (tmp_path / "ledger.csv").write_bytes(plaintext)

    with (tmp_path / "ledger.csv").open("rb") as source:
        sink = file_sink(
            output_root=tmp_path.absolute(),
            relative_destination="ledger.csv.cse",
            policy=policy,
            source=source,
        )
        assert isinstance(sink, TransactionalSink)
        protector.seal_stream(source, sink, context=CONTEXT)
    sealed = (tmp_path / "ledger.csv.cse").read_bytes()
    assert b"acme" not in sealed

    with (tmp_path / "ledger.csv.cse").open("rb") as source:
        protector.open_stream(
            source,
            file_sink(
                output_root=tmp_path.absolute(),
                relative_destination="restored.csv",
                policy=policy,
                source=source,
            ),
            context=CONTEXT,
        )
    assert (tmp_path / "restored.csv").read_bytes() == plaintext


def test_tampered_input_publishes_nothing(tmp_path: Path) -> None:
    policy = Policy(chunk_size=64)
    protector = _protector(policy)
    sink = file_sink(
        output_root=tmp_path.absolute(),
        relative_destination="sealed.bin",
        policy=policy,
    )
    protector.seal_stream(io.BytesIO(b"x" * 1000), sink, context=CONTEXT)
    tampered = bytearray((tmp_path / "sealed.bin").read_bytes())
    tampered[-5] ^= 0x10

    with pytest.raises(AuthenticationError):
        protector.open_stream(
            io.BytesIO(bytes(tampered)),
            file_sink(
                output_root=tmp_path.absolute(),
                relative_destination="plain.bin",
                policy=policy,
            ),
            context=CONTEXT,
        )
    assert sorted(path.name for path in tmp_path.iterdir()) == ["sealed.bin"]


@pytest.mark.parametrize(
    ("policy_allows", "requested", "replaced"),
    [
        (False, False, False),
        (False, True, False),
        (True, False, False),
        (True, True, True),
    ],
)
def test_overwrite_needs_policy_and_caller(
    tmp_path: Path,
    policy_allows: bool,
    requested: bool,
    replaced: bool,
) -> None:
    (tmp_path / "out.bin").write_bytes(b"original")
    policy = Policy(allow_overwrite=policy_allows)
    protector = _protector(policy)

    def run() -> None:
        protector.seal_stream(
            io.BytesIO(b"new"),
            file_sink(
                output_root=tmp_path.absolute(),
                relative_destination="out.bin",
                policy=policy,
                overwrite=requested,
            ),
            context=CONTEXT,
        )

    if replaced:
        run()
        assert (tmp_path / "out.bin").read_bytes() != b"original"
    else:
        with pytest.raises(CryptographySuiteError) as captured:
            run()
        assert captured.value.code is ErrorCode.OUTPUT_EXISTS
        assert (tmp_path / "out.bin").read_bytes() == b"original"


def test_output_can_never_be_the_open_input(tmp_path: Path) -> None:
    policy = Policy(allow_overwrite=True)
    protector = _protector(policy)
    target = tmp_path / "data.bin"
    target.write_bytes(b"precious input")

    with target.open("rb") as source:
        with pytest.raises(CryptographySuiteError) as captured:
            protector.seal_stream(
                source,
                file_sink(
                    output_root=tmp_path.absolute(),
                    relative_destination="data.bin",
                    policy=policy,
                    overwrite=True,
                    source=source,
                ),
                context=CONTEXT,
            )
    assert captured.value.code is ErrorCode.IO_FAILED
    assert target.read_bytes() == b"precious input"


def test_factory_validates_arguments(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        file_sink(
            output_root=tmp_path.absolute(),
            relative_destination="x",
            policy="policy",  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        file_sink(
            output_root=tmp_path.absolute(),
            relative_destination="x",
            policy=Policy(),
            overwrite=1,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        file_sink(output_root="relative", relative_destination="x", policy=Policy())


def test_source_descriptor_is_used_only_when_it_is_real(tmp_path: Path) -> None:
    from cryptography_suite.streaming import files

    assert files._source_fd(None) is None
    assert files._source_fd(object()) is None
    assert files._source_fd(io.BytesIO(b"in memory")) is None
    with (tmp_path / "real.bin").open("wb") as handle:
        assert files._source_fd(handle) == handle.fileno()
