"""Cross-check the published v4.0 vectors three ways.

1. Regenerating the vectors from their fixed inputs is byte-identical.
2. ``Protector`` opens every vector and rejects every negative case with the
   specified code.
3. An independent reader written only from docs/v4/spec/envelope-format.md
   (it imports nothing from cryptography_suite) decrypts every vector and
   envelopes freshly sealed by ``Protector``.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO_ROOT
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fake_provider import BorrowedSecret, FakeKeyProvider, MemorySink

from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderKeyState,
    ProviderRequest,
    SecretBuffer,
    WrappedKey,
)

VECTORS_PATH = REPO_ROOT / "docs" / "v4" / "spec" / "vectors" / "envelope-v4.0.json"
VECTORS: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _context(entries: list[list[Any]]) -> EncryptionContext:
    values: dict[str, str | bytes] = {}
    for key, value in entries:
        values[key] = (
            bytes.fromhex(value["bytes"]) if "bytes" in value else value["text"]
        )
    return EncryptionContext(values)


class VectorProvider:
    """Returns the vector DEK for its wrapped bytes when the binding matches."""

    provider_id = "test.vector"

    def __init__(self) -> None:
        self._entries: dict[bytes, tuple[bytes, str]] = {}
        for vector in VECTORS["vectors"]:
            for recipient in vector["recipients"]:
                self._entries[bytes.fromhex(recipient["wrapped_dek_hex"])] = (
                    bytes.fromhex(vector["dek_hex"]),
                    vector["intermediate"]["binding_sha256_hex"],
                )

    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: ProviderRequest
    ) -> SecretBuffer:
        del request
        entry = self._entries.get(wrapped_key.opaque_bytes)
        if entry is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        dek, binding_hash = entry
        if hashlib.sha256(binding).hexdigest() != binding_hash:
            raise AuthenticationError()
        return BorrowedSecret(dek)

    def wrap_data_key(self, *args: object, **kwargs: object) -> WrappedKey:
        raise AssertionError("vectors are never sealed through the provider")

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        return KeyDescription(
            key=KeyRef(self.provider_id, key.key_id, key.version or "1"),
            capabilities=frozenset({KeyCapability.UNWRAP}),
            state=ProviderKeyState.ENABLED,
            observed_at=__import__("datetime").datetime.now(
                __import__("datetime").timezone.utc
            ),
        )

    def health_check(self, *, request: ProviderRequest) -> Any:
        raise AssertionError("not used")


def _protector() -> Protector:
    return Protector(
        provider=VectorProvider(),
        policy=Policy(chunk_size=8, max_chunk_size=1024),
        primary_key=KeyRef("test.vector", "vector-key"),
    )


def test_vectors_are_reproducible_from_their_inputs() -> None:
    result = subprocess.run(
        [sys.executable, "tools/generate_envelope_vectors.py", "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_protector_opens_every_vector(vector: dict[str, Any]) -> None:
    envelope = bytes.fromhex(vector["envelope_hex"])
    protector = _protector()
    assert protector.open(
        envelope, context=_context(vector["context"])
    ) == bytes.fromhex(vector["plaintext_hex"])
    sink = MemorySink(max_write_size=5)
    protector.open_stream(
        io.BytesIO(envelope), sink, context=_context(vector["context"])
    )
    assert sink.committed == bytes.fromhex(vector["plaintext_hex"])
    metadata = protector.inspect(envelope)
    assert metadata.profile == vector["profile"]
    assert metadata.policy_id == vector["policy_id"]
    assert len(metadata.recipients) == len(vector["recipients"])


@pytest.mark.parametrize("case", VECTORS["negative"], ids=lambda c: c["name"])
def test_protector_rejects_every_negative_vector(case: dict[str, Any]) -> None:
    with pytest.raises(CryptographySuiteError) as captured:
        _protector().open(
            bytes.fromhex(case["envelope_hex"]), context=_context(case["context"])
        )
    assert captured.value.code is ErrorCode(case["expected_error"])


# ---------------------------------------------------------------------------
# Independent reader. Deliberately self-contained: it follows the
# specification text, not the package implementation.


def _cbor(data: bytes, offset: int = 0) -> tuple[Any, int]:
    initial = data[offset]
    major, info = initial >> 5, initial & 0x1F
    offset += 1
    if info < 24:
        argument = info
    else:
        size = {24: 1, 25: 2, 26: 4, 27: 8}[info]
        argument = int.from_bytes(data[offset : offset + size], "big")
        offset += size
    if major == 0:
        return argument, offset
    if major in (2, 3):
        raw = data[offset : offset + argument]
        return (raw if major == 2 else raw.decode("utf-8")), offset + argument
    if major == 4:
        items = []
        for _ in range(argument):
            item, offset = _cbor(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        mapping = {}
        for _ in range(argument):
            key, offset = _cbor(data, offset)
            mapping[key], offset = _cbor(data, offset)
        return mapping, offset
    raise ValueError("unsupported CBOR")


def _encode_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | info]) + value.to_bytes(size, "big")
    raise ValueError("too large")


def _encode(value: Any) -> bytes:
    if isinstance(value, int):
        return _encode_head(0, value)
    if isinstance(value, bytes):
        return _encode_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _encode_head(4, len(value)) + b"".join(_encode(item) for item in value)
    pairs = sorted((_encode(key), _encode(item)) for key, item in value.items())
    return _encode_head(5, len(pairs)) + b"".join(key + item for key, item in pairs)


def reference_open(envelope: bytes, dek: bytes, context: dict[str, Any]) -> bytes:
    magic, major, _minor, profile, flags, header_len, recipients_len = struct.unpack(
        ">4sBBBBII", envelope[:16]
    )
    assert magic == b"\x89CSE" and major == 4 and flags == 0
    header_bytes = envelope[16 : 16 + header_len]
    header, _ = _cbor(header_bytes)
    protected = envelope[:12] + header_bytes
    digest = hashlib.sha512(protected).digest()
    schedule = HKDF(
        algorithm=hashes.SHA512(),
        length=128,
        salt=header[2],
        info=b"cryptography-suite/v4 suite-1 key-schedule",
    ).derive(dek)
    content_key, commitment = schedule[0:32], schedule[32:64]
    context_key, recipients_key = schedule[64:96], schedule[96:128]
    assert hmac.compare_digest(commitment, header[4])
    expected_context = hmac.new(
        context_key,
        b"cryptography-suite/v4 context\x00" + _encode(context),
        hashlib.sha256,
    ).digest()
    assert hmac.compare_digest(expected_context, header[5])
    recipients_start = 16 + header_len
    section, _ = _cbor(envelope[recipients_start : recipients_start + recipients_len])
    expected_mac = hmac.new(
        recipients_key,
        b"cryptography-suite/v4 recipients\x00" + digest + _encode(section[1]),
        hashlib.sha256,
    ).digest()
    assert hmac.compare_digest(expected_mac, section[2])
    offset = recipients_start + recipients_len
    index = 0
    output = b""
    aead = AESGCM(content_key)
    while True:
        record_type, length = struct.unpack(">BI", envelope[offset : offset + 5])
        offset += 5
        aad = (
            b"cryptography-suite/v4 record\x00"
            + digest
            + index.to_bytes(8, "big")
            + bytes([record_type])
        )
        nonce = bytes(4) + index.to_bytes(8, "big")
        output += aead.decrypt(nonce, envelope[offset : offset + length], aad)
        offset += length
        index += 1
        if record_type == 1:
            break
    assert offset == len(envelope)
    if profile == 1:
        assert len(output) == header[9]
    return output


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_independent_reader_decrypts_every_vector(vector: dict[str, Any]) -> None:
    context = dict(_context(vector["context"]).items())
    plaintext = reference_open(
        bytes.fromhex(vector["envelope_hex"]), bytes.fromhex(vector["dek_hex"]), context
    )
    assert plaintext == bytes.fromhex(vector["plaintext_hex"])
    assert _encode(context).hex() == vector["intermediate"]["canonical_context_hex"]


@pytest.mark.parametrize("size", [0, 5, 64, 65, 300])
def test_independent_reader_decrypts_protector_output(size: int) -> None:
    provider = FakeKeyProvider()
    provider.add_key("orders")
    protector = Protector(
        provider=provider,
        policy=Policy(chunk_size=64, record_creation_time=True),
        primary_key=KeyRef(provider.provider_id, "orders"),
    )
    context = EncryptionContext({"tenant": "acme", "blob": b"\x00\x01"}, purpose="x")
    plaintext = bytes(index % 256 for index in range(size))
    envelope = protector.seal(plaintext, context=context).data

    from cryptography_suite.envelope import codec

    prefix = codec.read_prefix(codec.ByteSource(envelope), protector._limits(1 << 20))
    recipient = prefix.recipients[0]
    secret = provider.unwrap_data_key(
        recipient.to_wrapped_key(),
        binding=prefix.protected_bytes,
        request=ProviderRequest(deadline=None, cancel=None, operation_id="op_test"),
    )
    dek = bytes(secret.readonly_view())
    assert reference_open(envelope, dek, dict(context.items())) == plaintext


def test_specification_document_names_every_normative_constant() -> None:
    spec = (REPO_ROOT / "docs" / "v4" / "spec" / "envelope-format.md").read_text(
        encoding="utf-8"
    )
    for constant in (
        "89 43 53 45",
        "cryptography-suite/v4 suite-1 key-schedule",
        "cryptography-suite/v4 context",
        "cryptography-suite/v4 recipients",
        "cryptography-suite/v4 record",
        "CS4-AES256GCM-HKDF-SHA512-COMMIT",
    ):
        assert constant in spec
    assert Path(VECTORS_PATH).name in spec
