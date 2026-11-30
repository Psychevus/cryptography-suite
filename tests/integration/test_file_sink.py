"""The public file sink applies policy overwrite gates and input identity."""

from __future__ import annotations

import io
import pickle
from pathlib import Path

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    EnvelopeError,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
)
from cryptography_suite.errors import OperationalError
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


def test_sink_failures_are_the_documented_error_families(tmp_path: Path) -> None:
    """Existing output, I/O, and misuse are ``OperationalError``; output over
    the sink's bounds is ``EnvelopeError``, like every other resource limit.
    Before, all of them were a private class outside both families, so
    ``except OperationalError`` missed an existing output file."""
    policy = Policy(chunk_size=16, max_chunk_size=16)
    protector = _protector(policy)
    (tmp_path / "taken.cse").write_bytes(b"keep me")

    with pytest.raises(OperationalError) as exists:
        protector.seal_stream(
            io.BytesIO(b"payload"),
            file_sink(
                output_root=tmp_path.absolute(),
                relative_destination="taken.cse",
                policy=policy,
            ),
            context=CONTEXT,
        )
    assert exists.value.code is ErrorCode.OUTPUT_EXISTS
    assert (tmp_path / "taken.cse").read_bytes() == b"keep me"

    sink = file_sink(
        output_root=tmp_path.absolute(), relative_destination="big.cse", policy=policy
    )
    with pytest.raises(EnvelopeError) as limit:
        sink.write(b"x" * (sink.max_write_size + 1))
    assert limit.value.code is ErrorCode.LIMIT_EXCEEDED
    sink.commit()
    with pytest.raises(OperationalError) as misuse:
        sink.write(b"late")
    assert misuse.value.code is ErrorCode.INTERNAL_ERROR

    for error in (exists.value, limit.value, misuse.value):
        clone = pickle.loads(pickle.dumps(error))
        assert type(clone) is type(error)
        assert clone.code is error.code
