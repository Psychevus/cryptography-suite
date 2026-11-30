"""RFC-0008: v3 files into v4 envelopes, against vectors made by v3 itself.

``tests/vectors/legacy/v3-legacy-vectors.json`` was produced by running the
original v3 code (``tools/generate_legacy_vectors.py``): the 3.0.0 release's
``encrypt_file`` and ``aes_encrypt``, and the unreleased 3.x line's CSF
writer, each decrypted again by v3 before it was recorded.
"""

from __future__ import annotations

import io
import json
import pickle
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO_ROOT

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    EnvelopeError,
    ErrorCode,
    MigrationError,
    Policy,
    PolicyError,
    Protector,
)
from cryptography_suite import migration as migration_module
from cryptography_suite.errors import OperationalError
from cryptography_suite.legacy import (
    MAX_ONE_SHOT_PLAINTEXT,
    SUPPORTED_FORMATS,
    LegacyFormat,
    LegacyKdf,
    _adapters,
    open_legacy,
)
from cryptography_suite.migration import RECEIPT_SCHEMA, migrate_legacy
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)
from cryptography_suite.streaming import file_sink

VECTORS = json.loads(
    (REPO_ROOT / "tests" / "vectors" / "legacy" / "v3-legacy-vectors.json").read_text(
        encoding="utf-8"
    )
)
PASSWORD = VECTORS["password"].encode()
SHORT = bytes.fromhex(VECTORS["plaintexts"]["short"])
LONG = bytes(range(256)) * 280
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="migration")


def _data(vector: dict[str, Any]) -> bytes:
    if "file" in vector:
        return bytes.fromhex(vector["file"])
    return str(vector["encoded"]).encode("ascii")


def _vector(legacy_format: str, kdf: str = "scrypt", plaintext: str = "short") -> bytes:
    for vector in VECTORS["vectors"]:
        if (vector["format"], vector["kdf"], vector["plaintext"]) == (
            legacy_format,
            kdf,
            plaintext,
        ):
            return _data(vector)
    raise LookupError(legacy_format)


def _declared(legacy_format: str, kdf: str) -> LegacyKdf | None:
    return None if legacy_format.startswith("csf") else LegacyKdf(kdf)


def _open(data: bytes, legacy_format: str, **options: Any) -> bytes:
    options.setdefault("password", PASSWORD)
    options.setdefault(
        "kdf", None if legacy_format.startswith("csf") else LegacyKdf("scrypt")
    )
    return open_legacy(io.BytesIO(data), legacy_format=legacy_format, **options).read()


def _code(error: pytest.ExceptionInfo[Any]) -> ErrorCode:
    code: ErrorCode = error.value.code
    return code


# ---------------------------------------------------------------------------
# The adapters


@pytest.mark.parametrize(
    "vector",
    VECTORS["vectors"],
    ids=lambda v: f"{v['format']}-{v['kdf']}-{v['plaintext']}",
)
def test_every_v3_vector_opens_to_its_plaintext(vector: dict[str, Any]) -> None:
    data = _data(vector)
    reader = open_legacy(
        io.BytesIO(data),
        legacy_format=vector["format"],
        password=PASSWORD,
        kdf=_declared(vector["format"], vector["kdf"]),
    )
    pieces = []
    while piece := reader.read(1000):
        pieces.append(piece)
    plaintext = b"".join(pieces)
    assert plaintext == (SHORT if vector["plaintext"] == "short" else LONG)
    assert reader.finished and reader.readable()
    assert reader.plaintext_bytes == len(plaintext)
    assert reader.source_bytes == len(data)
    assert reader.kdf.algorithm == vector["kdf"]


def test_the_vectors_cover_every_supported_format_and_kdf() -> None:
    covered = {(v["format"], v["kdf"]) for v in VECTORS["vectors"]}
    assert covered == {
        (fmt.value, kdf)
        for fmt in SUPPORTED_FORMATS
        for kdf in ("scrypt", "pbkdf2", "argon2")
    }


@pytest.mark.parametrize("legacy_format", ["csf-v2", "csf-v1", "raw-aes"])
def test_every_single_bit_change_is_refused(legacy_format: str) -> None:
    data = _vector(legacy_format, "pbkdf2")
    kdf = _declared(legacy_format, "pbkdf2")
    for position in range(len(data)):
        for bit in (0x01, 0x80):
            changed = bytearray(data)
            changed[position] ^= bit
            with pytest.raises((AuthenticationError, EnvelopeError)):
                open_legacy(
                    io.BytesIO(bytes(changed)),
                    legacy_format=legacy_format,
                    password=PASSWORD,
                    kdf=kdf,
                ).read()


@pytest.mark.parametrize("legacy_format", ["csf-v2", "raw-aes"])
def test_every_truncation_is_refused(legacy_format: str) -> None:
    data = _vector(legacy_format)
    for length in range(len(data)):
        with pytest.raises((AuthenticationError, EnvelopeError)):
            _open(data[:length], legacy_format)


def test_a_wrong_password_is_an_authentication_failure() -> None:
    for legacy_format in ("csf-v2", "raw-aes", "password-aes-v3"):
        with pytest.raises(AuthenticationError):
            _open(_vector(legacy_format), legacy_format, password=b"wrong")


def test_nothing_is_detected_or_retried_as_another_format() -> None:
    # A CSF file declared as raw parses its header as salt and nonce, and fails
    # authentication; a raw file declared as CSF is refused, never read as raw.
    with pytest.raises(AuthenticationError):
        _open(_vector("csf-v2"), "raw-aes")
    with pytest.raises(EnvelopeError) as raised:
        _open(_vector("raw-aes"), "csf-v2")
    assert _code(raised) is ErrorCode.FORMAT_INVALID
    # One CSF version is never accepted as the other: no downgrade to v1's
    # unauthenticated header.
    for data, declared in (
        (_vector("csf-v2"), "csf-v1"),
        (_vector("csf-v1"), "csf-v2"),
    ):
        with pytest.raises(EnvelopeError) as raised:
            _open(data, declared)
        assert _code(raised) is ErrorCode.FORMAT_INVALID


@pytest.mark.parametrize(
    ("offset", "value", "code"),
    [
        (4, 3, ErrorCode.FORMAT_UNSUPPORTED),  # unknown CSF version
        (5, 4, ErrorCode.FORMAT_INVALID),  # unknown KDF identifier
        (6, 15, ErrorCode.FORMAT_INVALID),  # salt length
        (7, 16, ErrorCode.FORMAT_INVALID),  # nonce length
        (8, 1, ErrorCode.FORMAT_INVALID),  # chunk size
    ],
)
def test_csf_header_fields_are_checked(
    offset: int, value: int, code: ErrorCode
) -> None:
    data = bytearray(_vector("csf-v2"))
    data[offset] = value
    with pytest.raises(EnvelopeError) as raised:
        _open(bytes(data), "csf-v2")
    assert _code(raised) is code


def test_a_declared_kdf_must_match_a_csf_header() -> None:
    with pytest.raises(EnvelopeError) as raised:
        _open(_vector("csf-v2", "scrypt"), "csf-v2", kdf=LegacyKdf("pbkdf2"))
    assert _code(raised) is ErrorCode.FORMAT_INVALID
    # Declaring the recorded algorithm, with v3's parameters, is allowed.
    assert (
        _open(_vector("csf-v2", "argon2"), "csf-v2", kdf=LegacyKdf("argon2")) == SHORT
    )


def test_argon2_parameters_must_match_the_ones_used() -> None:
    other = LegacyKdf("argon2", argon2_memory_kib=32_768)
    with pytest.raises(AuthenticationError):
        _open(_vector("raw-aes", "argon2"), "raw-aes", kdf=other)


def test_unrecorded_kdfs_must_be_declared() -> None:
    for legacy_format in ("raw-aes", "password-aes-v3"):
        with pytest.raises(ValueError, match="does not record"):
            open_legacy(
                io.BytesIO(_vector(legacy_format)),
                legacy_format=legacy_format,
                password=PASSWORD,
            )


def test_password_aes_v3_is_strict_base64() -> None:
    encoded = _vector("password-aes-v3")
    assert _open(encoded + b"\r\n", "password-aes-v3") == SHORT
    for bad in (encoded[:-1], b"*" + encoded[1:], encoded + b" ", "é".encode()):
        with pytest.raises(EnvelopeError) as raised:
            _open(bad, "password-aes-v3")
        assert _code(raised) is ErrorCode.FORMAT_INVALID


def test_password_aes_v3_input_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_adapters, "MAX_ONE_SHOT_PLAINTEXT", 10)
    with pytest.raises(EnvelopeError) as raised:
        _open(_vector("password-aes-v3"), "password-aes-v3")
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED


def test_plaintext_is_bounded() -> None:
    with pytest.raises(EnvelopeError) as raised:
        _open(_vector("csf-v2", "scrypt", "long"), "csf-v2", max_plaintext_bytes=1_000)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    reader = open_legacy(
        io.BytesIO(_vector("password-aes-v3")),
        legacy_format="password-aes-v3",
        password=PASSWORD,
        kdf=LegacyKdf("scrypt"),
        max_plaintext_bytes=_adapters.MAX_STREAM_PLAINTEXT,
    )
    assert reader._limit == MAX_ONE_SHOT_PLAINTEXT
    assert reader.read() == SHORT


def test_formats_without_an_adapter_are_refused() -> None:
    for name in ("local-keystore", "pem-der"):
        with pytest.raises(EnvelopeError) as raised:
            _open(b"x", name)
        assert _code(raised) is ErrorCode.FORMAT_UNSUPPORTED
    with pytest.raises(ValueError, match="unknown legacy format"):
        _open(b"x", "csf-v9")


def test_arguments_are_checked() -> None:
    data = io.BytesIO(_vector("csf-v2"))
    for password in (b"", "text", b"x" * 16_385):
        with pytest.raises(ValueError):
            open_legacy(data, legacy_format="csf-v2", password=password)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        open_legacy(data, legacy_format="csf-v2", password=PASSWORD, kdf="scrypt")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        open_legacy(object(), legacy_format="csf-v2", password=PASSWORD)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        open_legacy(
            data, legacy_format="csf-v2", password=PASSWORD, max_plaintext_bytes=-1
        )


@pytest.mark.parametrize(
    "options",
    [
        {"algorithm": "md5"},
        {"algorithm": "scrypt", "scrypt_n": 3},
        {"algorithm": "scrypt", "scrypt_n": 2**21},
        {"algorithm": "scrypt", "scrypt_r": 0},
        {"algorithm": "scrypt", "scrypt_p": 17},
        {"algorithm": "pbkdf2", "pbkdf2_iterations": 0},
        {"algorithm": "argon2", "argon2_lanes": 65},
        {"algorithm": "argon2", "argon2_lanes": 2, "argon2_memory_kib": 15},
        {"algorithm": "argon2", "argon2_iterations": True},
    ],
)
def test_kdf_parameters_are_bounded(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        LegacyKdf(**options)


def test_argon2_without_backend_support_is_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.kdf.argon2", None)
    with pytest.raises(EnvelopeError) as raised:
        _open(_vector("csf-v2", "argon2"), "csf-v2")
    assert _code(raised) is ErrorCode.FORMAT_UNSUPPORTED


def test_the_format_enum_names_every_rfc_0008_format() -> None:
    assert [item.value for item in LegacyFormat] == [
        "csf-v2",
        "csf-v1",
        "raw-aes",
        "password-aes-v3",
        "local-keystore",
        "pem-der",
    ]


# ---------------------------------------------------------------------------
# The migration


def _protector(
    *formats: str, days: int = 30, identity: bool = True, **policy: Any
) -> Protector:
    provider = HpkeRecipientProvider()
    private = generate_private_key()
    key = (
        provider.add_identity("archive", private)
        if identity
        else provider.add_recipient("archive", private.public_key())
    )
    migration = Policy.migration(
        deadline=datetime.now(UTC) + timedelta(days=days),
        legacy_formats=formats or ("csf-v2", "csf-v1", "raw-aes", "password-aes-v3"),
        base=Policy(**policy),
    )
    return Protector(provider=provider, policy=migration, primary_key=key)


def _sink(root: Path, name: str = "migrated.cse") -> Any:
    return file_sink(output_root=root, relative_destination=name, policy=Policy())


def test_a_migration_publishes_a_verified_envelope(tmp_path: Path) -> None:
    protector = _protector()
    source = io.BytesIO(_vector("csf-v2", "scrypt", "long"))
    receipt = migrate_legacy(
        protector,
        source,
        _sink(tmp_path.resolve()),
        legacy_format="csf-v2",
        password=PASSWORD,
        context=CONTEXT,
        backup_confirmed=True,
    )
    envelope = (tmp_path / "migrated.cse").read_bytes()
    assert protector.open(envelope, context=CONTEXT) == LONG
    assert receipt.verification == "verified" and not receipt.dry_run
    assert receipt.plaintext_bytes == len(LONG)
    assert receipt.envelope_bytes == len(envelope)
    assert receipt.recipients == protector.inspect(envelope).recipients
    assert receipt.policy_id == protector.policy.policy_id
    document = json.loads(receipt.to_json())
    assert document["schema_version"] == RECEIPT_SCHEMA
    assert document["source_retained"] is True
    text = receipt.to_json()
    for secret in (VECTORS["password"], "acme", str(tmp_path)):
        assert secret not in text


def test_a_dry_run_does_everything_but_publish() -> None:
    protector = _protector()
    receipt = migrate_legacy(
        protector,
        io.BytesIO(_vector("raw-aes")),
        None,
        legacy_format="raw-aes",
        password=PASSWORD,
        context=CONTEXT,
        kdf=LegacyKdf("scrypt"),
    )
    assert receipt.dry_run and receipt.verification == "verified"
    assert receipt.plaintext_bytes == len(SHORT)
    assert any("declared by the caller" in warning for warning in receipt.warnings)


def test_migration_needs_policy_permission_and_a_backup(tmp_path: Path) -> None:
    arguments: dict[str, Any] = {
        "legacy_format": "csf-v2",
        "password": PASSWORD,
        "context": CONTEXT,
    }
    for protector in (
        _protector("raw-aes"),  # another format
        _protector("csf-v2", days=-1),  # deadline passed
    ):
        with pytest.raises(PolicyError) as raised:
            migrate_legacy(protector, io.BytesIO(_vector("csf-v2")), None, **arguments)
        assert _code(raised) is ErrorCode.LEGACY_DENIED
    with pytest.raises(PolicyError) as raised:
        migrate_legacy(
            _protector(),
            io.BytesIO(_vector("csf-v2")),
            _sink(tmp_path.resolve()),
            **arguments,
        )
    assert _code(raised) is ErrorCode.POLICY_DENIED
    assert not (tmp_path / "migrated.cse").exists()


def test_a_wrong_password_publishes_nothing(tmp_path: Path) -> None:
    with pytest.raises(AuthenticationError):
        migrate_legacy(
            _protector(),
            io.BytesIO(_vector("csf-v2", "scrypt", "long")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=b"wrong",
            context=CONTEXT,
            backup_confirmed=True,
        )
    assert list(tmp_path.iterdir()) == []


def test_an_envelope_that_cannot_be_reopened_is_not_published(tmp_path: Path) -> None:
    """A protector holding only a public key can seal but not verify."""
    with pytest.raises(MigrationError) as raised:
        migrate_legacy(
            _protector(identity=False),
            io.BytesIO(_vector("csf-v2")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
        )
    assert _code(raised) is ErrorCode.MIGRATION_VERIFY_FAILED
    assert list(tmp_path.iterdir()) == []


def test_a_reopened_plaintext_that_differs_is_not_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = migration_module._DigestSink.write

    def tamper(self: Any, chunk: bytes) -> None:
        original(self, chunk[:-1] + bytes([chunk[-1] ^ 1]))

    monkeypatch.setattr(migration_module._DigestSink, "write", tamper)
    with pytest.raises(MigrationError) as raised:
        migrate_legacy(
            _protector(),
            io.BytesIO(_vector("csf-v2")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
        )
    assert _code(raised) is ErrorCode.MIGRATION_VERIFY_FAILED
    assert list(tmp_path.iterdir()) == []


def test_cancellation_publishes_nothing(tmp_path: Path) -> None:
    with pytest.raises(OperationalError) as raised:
        migrate_legacy(
            _protector(),
            io.BytesIO(_vector("csf-v2", "scrypt", "long")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
            cancel=lambda: True,
        )
    assert _code(raised) is ErrorCode.CANCELLED
    assert list(tmp_path.iterdir()) == []


def test_a_failure_before_the_sink_is_used_stops_the_verifier() -> None:
    protector = _protector(required_context_keys=frozenset({"region"}))
    with pytest.raises(PolicyError):
        migrate_legacy(
            protector,
            io.BytesIO(_vector("csf-v2")),
            None,
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
        )


def test_migration_arguments_are_checked() -> None:
    with pytest.raises(TypeError):
        migrate_legacy(
            object(),  # type: ignore[arg-type]
            io.BytesIO(),
            None,
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
        )
    with pytest.raises(TypeError):
        migrate_legacy(
            _protector(),
            io.BytesIO(),
            None,
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed="yes",  # type: ignore[arg-type]
        )


def test_the_source_is_never_modified() -> None:
    data = _vector("raw-aes", "pbkdf2")
    source = io.BytesIO(data)
    migrate_legacy(
        _protector(),
        source,
        None,
        legacy_format="raw-aes",
        password=PASSWORD,
        context=CONTEXT,
        kdf=LegacyKdf("pbkdf2"),
    )
    assert source.getvalue() == data


def test_errors_cross_processes() -> None:
    error = MigrationError(ErrorCode.MIGRATION_VERIFY_FAILED)
    assert pickle.loads(pickle.dumps(error)).code is ErrorCode.MIGRATION_VERIFY_FAILED


# ---------------------------------------------------------------------------
# Blind review (RFC-0035): MIG-2, MIG-3, MIG-4, MIG-7


def test_refusals_before_sealing_leave_no_staging_file(tmp_path: Path) -> None:
    """MIG-2: the destination's temporary file is released on every failure."""
    root = tmp_path.resolve()
    cases: list[tuple[Protector, bytes, str, dict[str, Any]]] = [
        (_protector("csf-v1"), _vector("csf-v2"), "csf-v2", {}),
        (_protector(), _vector("raw-aes"), "csf-v2", {}),
        (_protector(), _vector("raw-aes"), "raw-aes", {"kdf": None}),
        (_protector(), _vector("csf-v2"), "csf-v2", {"backup_confirmed": False}),
    ]
    for protector, data, legacy_format, options in cases:
        options.setdefault("backup_confirmed", True)
        options.setdefault("kdf", _declared(legacy_format, "scrypt"))
        with pytest.raises((PolicyError, EnvelopeError, ValueError)):
            migrate_legacy(
                protector,
                io.BytesIO(data),
                _sink(root),
                legacy_format=legacy_format,
                password=PASSWORD,
                context=CONTEXT,
                **options,
            )
        assert list(root.iterdir()) == [], legacy_format


class _AbortFails:
    """A destination whose abort fails: the original error must survive."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.max_write_size = inner.max_write_size

    def write(self, chunk: bytes) -> None:
        self.inner.write(chunk)

    def commit(self) -> None:
        self.inner.commit()

    def abort(self) -> None:
        self.inner.abort()
        raise OSError("cleanup failed")


def test_a_failing_cleanup_does_not_hide_the_failure(tmp_path: Path) -> None:
    with pytest.raises(AuthenticationError):
        migrate_legacy(
            _protector(),
            io.BytesIO(_vector("csf-v2")),
            _AbortFails(_sink(tmp_path.resolve())),
            legacy_format="csf-v2",
            password=b"not the password",
            context=CONTEXT,
            backup_confirmed=True,
        )
    with pytest.raises(PolicyError):
        migrate_legacy(
            _protector("csf-v1"),
            io.BytesIO(_vector("csf-v2")),
            _AbortFails(_sink(tmp_path.resolve(), "other.cse")),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
        )


class _CancelAwareProvider(HpkeRecipientProvider):
    """Unwraps only after the caller cancels, as a hung key service would."""

    def unwrap_data_key(self, wrapped_key: Any, *, binding: bytes, request: Any) -> Any:
        import time

        started = time.monotonic()
        while request.cancel is None or not request.cancel():
            if time.monotonic() - started > 20:
                raise AssertionError("cancellation never reached the verifier")
            time.sleep(0.01)
        raise OperationalError(ErrorCode.CANCELLED)


def test_cancellation_reaches_the_verifier(tmp_path: Path) -> None:
    """MIG-3: a hung verifier does not hold the migration past its cancel."""
    import time

    provider = _CancelAwareProvider()
    key = provider.add_identity("archive", generate_private_key())
    policy = Policy.migration(
        deadline=datetime.now(UTC) + timedelta(days=1),
        legacy_formats=["csf-v2"],
        base=Policy(chunk_size=16, max_chunk_size=1024),
    )
    protector = Protector(provider=provider, policy=policy, primary_key=key)
    deadline = time.monotonic() + 0.3
    started = time.monotonic()
    with pytest.raises(OperationalError) as raised:
        migrate_legacy(
            protector,
            io.BytesIO(_vector("csf-v2", "scrypt", "long")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
            cancel=lambda: time.monotonic() > deadline,
        )
    assert _code(raised) is ErrorCode.CANCELLED
    assert time.monotonic() - started < 10
    assert list(tmp_path.iterdir()) == []


class _SlowWrap(HpkeRecipientProvider):
    def wrap_data_key(
        self, data_key: Any, *, key: Any, binding: bytes, request: Any
    ) -> Any:
        import time

        time.sleep(1.2)
        return super().wrap_data_key(
            data_key, key=key, binding=binding, request=request
        )


def test_the_permission_is_checked_again_at_publication(tmp_path: Path) -> None:
    """MIG-4: a migration that outlasts its deadline publishes nothing."""
    provider = _SlowWrap()
    key = provider.add_identity("archive", generate_private_key())
    policy = Policy.migration(
        deadline=datetime.now(UTC) + timedelta(seconds=1), legacy_formats=["csf-v2"]
    )
    protector = Protector(provider=provider, policy=policy, primary_key=key)
    with pytest.raises(PolicyError) as raised:
        migrate_legacy(
            protector,
            io.BytesIO(_vector("csf-v2")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
        )
    assert _code(raised) is ErrorCode.LEGACY_DENIED
    assert list(tmp_path.iterdir()) == []


class _Trickle(io.RawIOBase):
    """A pipe that returns at most ``size`` bytes per read."""

    def __init__(self, data: bytes, size: int) -> None:
        self._data = memoryview(data)
        self._offset = 0
        self._size = size

    def readable(self) -> bool:
        return True

    def read(self, count: int = -1) -> bytes:
        count = self._size if count < 0 else min(count, self._size)
        piece = bytes(self._data[self._offset : self._offset + count])
        self._offset += len(piece)
        return piece


def test_short_reads_cost_linear_time() -> None:
    """MIG-7: reading a password-aes-v3 value in small pieces stays fast."""
    import base64
    import os
    import time

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce = os.urandom(16), os.urandom(12)
    key = LegacyKdf("scrypt").derive(PASSWORD, salt)
    plaintext = os.urandom(6 * 1024 * 1024)
    encoded = base64.b64encode(
        salt + nonce + AESGCM(bytes(key)).encrypt(nonce, plaintext, None)
    )
    started = time.monotonic()
    reader = open_legacy(
        _Trickle(encoded, 1024),  # type: ignore[arg-type]
        legacy_format="password-aes-v3",
        password=PASSWORD,
        kdf=LegacyKdf("scrypt"),
    )
    assert reader.read() == plaintext
    assert time.monotonic() - started < 10


class _DeafProvider(HpkeRecipientProvider):
    """A hung key service that ignores cancellation for a while."""

    def unwrap_data_key(self, wrapped_key: Any, *, binding: bytes, request: Any) -> Any:
        import time

        time.sleep(1.0)
        raise OperationalError(ErrorCode.CANCELLED)


def test_a_writer_waiting_on_the_verifier_notices_cancellation(tmp_path: Path) -> None:
    """MIG-3: the writer polls the cancel while the verifier is stuck."""
    import time

    provider = _DeafProvider()
    key = provider.add_identity("archive", generate_private_key())
    policy = Policy.migration(
        deadline=datetime.now(UTC) + timedelta(days=1),
        legacy_formats=["csf-v2"],
        base=Policy(chunk_size=16, max_chunk_size=1024),
    )
    protector = Protector(provider=provider, policy=policy, primary_key=key)
    deadline = time.monotonic() + 0.3
    checks: list[float] = []

    def cancel() -> bool:
        checks.append(time.monotonic())
        return time.monotonic() > deadline

    with pytest.raises(OperationalError) as raised:
        migrate_legacy(
            protector,
            io.BytesIO(_vector("csf-v2", "scrypt", "long")),
            _sink(tmp_path.resolve()),
            legacy_format="csf-v2",
            password=PASSWORD,
            context=CONTEXT,
            backup_confirmed=True,
            cancel=cancel,
        )
    assert _code(raised) is ErrorCode.CANCELLED
    assert list(tmp_path.iterdir()) == []
