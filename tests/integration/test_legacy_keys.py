"""RFC-0034: v3 key material, against vectors made by v3 itself.

``tests/vectors/legacy/v3-key-vectors.json`` was produced by running the
original v3 code (``tools/generate_legacy_key_vectors.py``): two local
keystores written by ``LocalKeyStore`` of 3.0.0 and of the unreleased 3.x
line, which then signed with every signing key they stored, and key files
written by 3.0.0's serializers and loaded again by its loaders.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import REPO_ROOT
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    EnvelopeError,
    ErrorCode,
    Policy,
    PolicyError,
    Protector,
    ProviderError,
)
from cryptography_suite.errors import OperationalError
from cryptography_suite.legacy import _keys
from cryptography_suite.migration import (
    INVENTORY_SCHEMA,
    KEY_IMPORT_SCHEMA,
    UNENCRYPTED_KEY_GRANT,
    KeyPurpose,
    import_legacy_key,
    inventory_keystore,
)
from cryptography_suite.providers.hpke import (
    DEFAULT_PROVIDER_ID,
    HpkeRecipientProvider,
    key_version,
    public_key_text,
)

VECTORS = json.loads(
    (REPO_ROOT / "tests" / "vectors" / "legacy" / "v3-key-vectors.json").read_text(
        encoding="utf-8"
    )
)
PASSWORD = VECTORS["password"].encode()
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="key-migration")
X25519_ALGORITHM = "cs4-hpke-x25519-hkdf-sha256-aes-256-gcm"
P384_ALGORITHM = "cs4-hpke-p384-hkdf-sha384-aes-256-gcm"
HPKE = KeyPurpose.HPKE_RECIPIENT


def _vector(name: str) -> dict[str, Any]:
    vector: dict[str, Any] = next(
        item for item in VECTORS["key_files"] if item["name"] == name
    )
    return vector


def _file(name: str) -> bytes:
    vector = _vector(name)
    if vector["encoding"] == "der":
        return bytes.fromhex(vector["der"])
    return str(vector["pem"]).encode("ascii")


def _policy(*formats: str, days: int = 30, base: Policy | None = None) -> Policy:
    return Policy.migration(
        deadline=datetime.now(UTC) + timedelta(days=days),
        legacy_formats=formats,
        base=base,
    )


def _import(name: str, **options: Any) -> Any:
    options.setdefault("policy", _policy("pem-der", UNENCRYPTED_KEY_GRANT))
    options.setdefault("purpose", HPKE)
    if _vector(name)["encrypted"]:
        options.setdefault("password", PASSWORD)
    provider = options.pop("provider", None) or HpkeRecipientProvider()
    return import_legacy_key(provider, "partner", _file(name), **options)


def _code(error: pytest.ExceptionInfo[Any]) -> ErrorCode:
    code: ErrorCode = error.value.code
    return code


def _tlv(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


#: X25519, Ed25519, X448, Ed448: the raw-key algorithms v3 could write.
RAW_KEY_OIDS = ["2b656e", "2b6570", "2b656f", "2b6571"]


def _raw_private_key(oid: str, size: int) -> bytes:
    """A PKCS #8 key whose raw private key has ``size`` bytes."""
    return _tlv(
        0x30,
        _tlv(0x02, b"\x00")
        + _tlv(0x30, _tlv(0x06, bytes.fromhex(oid)))
        + _tlv(0x04, _tlv(0x04, bytes(size))),
    )


@pytest.mark.parametrize("oid", RAW_KEY_OIDS)
@pytest.mark.parametrize("size", [0, 1, 31, 33])
def test_a_raw_key_of_the_wrong_length_is_format_invalid(oid: str, size: int) -> None:
    """Found by the coverage-guided fuzzer (fuzz/fuzz_keys.py, #210).

    OpenSSL reports such a key as an internal error, which escaped the
    reader as ``cryptography.exceptions.InternalError`` instead of its
    documented ``EnvelopeError``.
    """
    der = _raw_private_key(oid, size)
    pem = (
        b"-----BEGIN PRIVATE KEY-----\n"
        + base64.encodebytes(der)
        + b"-----END PRIVATE KEY-----\n"
    )
    for data in (der, pem):
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(data, password=None)
        assert _code(raised) is ErrorCode.FORMAT_INVALID


def _items(der: bytes) -> list[tuple[int, bytes]]:
    items, offset = [], 0
    while offset < len(der):
        tag, length, start = der[offset], der[offset + 1], offset + 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(der[start : start + count], "big")
            start += count
        items.append((tag, der[start : start + length]))
        offset = start + length
    return items


def _pem(label: str, der: bytes) -> bytes:
    body = base64.b64encode(der).decode("ascii")
    lines = [body[index : index + 64] for index in range(0, len(body), 64)]
    text = "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"])
    return (text + "\n").encode()


ENCRYPTED_DER = _file("x25519-private-encrypted-der")


def _encrypted(
    *,
    scheme: bytes | None = None,
    kdf: bytes | None = None,
    salt_tag: int = 0x04,
    iterations: bytes | None = None,
) -> bytes:
    """The v3 encrypted X25519 key, rebuilt with one part changed."""
    ((_, top),) = _items(ENCRYPTED_DER)
    (_, algorithm), (_, data) = _items(top)
    (_, scheme_oid), (_, parameters) = _items(algorithm)
    (_, kdf_node), (_, encryption) = _items(parameters)
    (_, kdf_oid), (_, kdf_parameters) = _items(kdf_node)
    (_, salt), (_, count), *rest = _items(kdf_parameters)
    pbkdf2 = (
        _tlv(salt_tag, salt)
        + _tlv(0x02, count if iterations is None else iterations)
        + b"".join(_tlv(tag, content) for tag, content in rest)
    )
    kdf_node = _tlv(0x06, kdf or kdf_oid) + _tlv(0x30, pbkdf2)
    parameters = _tlv(0x30, kdf_node) + _tlv(0x30, encryption)
    algorithm = _tlv(0x06, scheme or scheme_oid) + _tlv(0x30, parameters)
    return _tlv(0x30, _tlv(0x30, algorithm) + _tlv(0x04, data))


# ---------------------------------------------------------------------------
# pem-der: reading


@pytest.mark.parametrize("vector", VECTORS["key_files"], ids=lambda item: item["name"])
def test_every_v3_key_file_is_read_as_v3_wrote_it(vector: dict[str, Any]) -> None:
    password = PASSWORD if vector["encrypted"] else None
    key = _keys.parse_key(_file(vector["name"]), password=password)
    assert key.fingerprint == vector["spki_sha256"]
    assert (key.encoding, key.private, key.encrypted) == (
        vector["encoding"],
        vector["private"],
        vector["encrypted"],
    )
    assert key.iterations == (2048 if vector["encrypted"] else None)


def test_the_vectors_cover_every_structure_and_encoding() -> None:
    kinds = {
        (item["encoding"], item["private"], item["encrypted"])
        for item in VECTORS["key_files"]
    }
    for encoding in ("pem", "der"):
        assert {(encoding, True, True), (encoding, True, False)} <= kinds
        assert (encoding, False, False) in kinds
    algorithms = {
        _keys.parse_key(
            _file(item["name"]), password=PASSWORD if item["encrypted"] else None
        ).algorithm
        for item in VECTORS["key_files"]
    }
    assert algorithms == {"x25519", "ec-p384", "ed25519", "rsa-2048"}


def test_algorithm_names() -> None:
    keys: dict[str, Any] = {
        "x25519": x25519.X25519PrivateKey.generate(),
        "x448": x448.X448PrivateKey.generate(),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
        "ed448": ed448.Ed448PrivateKey.generate(),
        "ec-p256": ec.generate_private_key(ec.SECP256R1()),
        "ec-p384": ec.generate_private_key(ec.SECP384R1()),
        "ec-p521": ec.generate_private_key(ec.SECP521R1()),
        "ec-secp256k1": ec.generate_private_key(ec.SECP256K1()),
        "rsa-2048": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "dsa-1024": dsa.generate_private_key(key_size=1024),
    }
    for name, key in keys.items():
        assert _keys.algorithm_name(key.public_key()) == name
    assert _keys.algorithm_name(object()) == "other"


def test_the_password_goes_with_encryption_only() -> None:
    with pytest.raises(ValueError, match="encrypted"):
        _keys.parse_key(_file("x25519-private-encrypted"), password=None)
    for name in ("x25519-private-unencrypted", "x25519-public"):
        with pytest.raises(ValueError, match="not encrypted"):
            _keys.parse_key(_file(name), password=PASSWORD)


def test_a_wrong_password_or_changed_key_is_an_authentication_failure() -> None:
    with pytest.raises(AuthenticationError):
        _keys.parse_key(_file("x25519-private-encrypted"), password=b"wrong")
    changed = bytearray(ENCRYPTED_DER)
    changed[-1] ^= 1
    with pytest.raises(AuthenticationError):
        _keys.parse_key(bytes(changed), password=PASSWORD)


def test_the_structure_comes_from_the_label_or_the_der_shape() -> None:
    private_der = _file("x25519-private-unencrypted-der")
    public_der = _file("x25519-public-der")
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pkcs1 = rsa_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    sec1 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cases = {
        # Labels that are not PKCS #8 or SubjectPublicKeyInfo.
        _pem("RSA PRIVATE KEY", pkcs1): ErrorCode.FORMAT_UNSUPPORTED,
        _pem("CERTIFICATE", public_der): ErrorCode.FORMAT_UNSUPPORTED,
        # A label must name what its content is.
        _pem("PUBLIC KEY", private_der): ErrorCode.FORMAT_INVALID,
        _pem("ENCRYPTED PRIVATE KEY", private_der): ErrorCode.FORMAT_INVALID,
        # Traditional DER structures are not PKCS #8.
        pkcs1: ErrorCode.FORMAT_UNSUPPORTED,
        sec1: ErrorCode.FORMAT_UNSUPPORTED,
        # Not DER at all.
        b"": ErrorCode.FORMAT_INVALID,
        b"\x02\x01\x00": ErrorCode.FORMAT_INVALID,
        b"\x30": ErrorCode.FORMAT_INVALID,
        b"\x30\x00": ErrorCode.FORMAT_INVALID,
        public_der + b"\x00": ErrorCode.FORMAT_INVALID,
        public_der[:-1]: ErrorCode.FORMAT_INVALID,
        # Indefinite and over-long length forms.
        b"\x30\x80" + public_der[2:]: ErrorCode.FORMAT_INVALID,
        b"\x30\x84\x00\x00\x00\x02\x02\x00": ErrorCode.FORMAT_INVALID,
        b"\x30\x82\x00": ErrorCode.FORMAT_INVALID,
        # A sequence that ends after the algorithm, or continues with
        # neither an octet nor a bit string.
        _tlv(0x30, _tlv(0x30, b"")): ErrorCode.FORMAT_INVALID,
        _tlv(0x30, _tlv(0x30, b"") + _tlv(0x02, b"\x01")): (
            ErrorCode.FORMAT_UNSUPPORTED
        ),
        # PrivateKeyInfo missing its algorithm or key.
        _tlv(0x30, _tlv(0x02, b"\x00")): ErrorCode.FORMAT_INVALID,
        _tlv(0x30, _tlv(0x02, b"\x00") + _tlv(0x30, b"")): ErrorCode.FORMAT_INVALID,
    }
    for data, code in cases.items():
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(data, password=None)
        assert _code(raised) is code, data[:24]


def test_pem_is_one_strict_block() -> None:
    good = _file("x25519-public").decode("ascii")
    begin, body, end = (
        good.splitlines()[0],
        good.splitlines()[1:-1],
        good.splitlines()[-1],
    )
    two = (good + good).encode()
    cases = [
        two,
        "\n".join([begin, "Proc-Type: 4,ENCRYPTED", *body, end]).encode(),
        "\n".join([begin, *body, "", end]).encode(),
        "\n".join([begin, "".join(body) * 2, end]).encode(),
        "\n".join([begin, "!" + "".join(body)[1:], end]).encode(),
        "\n".join([begin, *body, end.replace("PUBLIC", "PRIVATE")]).encode(),
        "\n".join([begin.removesuffix("-----"), *body, end]).encode(),
        "\n".join([begin, end]).encode(),
        "\n".join([begin, *body, end]).encode().replace(b"A", b"\xc3\xa9", 1),
        "\n".join([begin, "=" * 4, end]).encode(),
    ]
    for data in cases:
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(data, password=None)
        assert _code(raised) is ErrorCode.FORMAT_INVALID, data[:60]
    # Trailing blank lines and CRLF line ends are the same file.
    assert _keys.parse_key(
        good.replace("\n", "\r\n").encode() + b"\r\n\r\n", password=None
    )


def test_unknown_and_malformed_keys_are_refused() -> None:
    unknown = _tlv(0x06, bytes([0x2A, 3, 4]))
    x25519_oid = _tlv(0x06, bytes([0x2B, 0x65, 0x6E]))
    cases = {
        _tlv(0x30, _tlv(0x30, unknown) + _tlv(0x03, b"\x00" + b"\x01" * 32)): (
            ErrorCode.FORMAT_UNSUPPORTED
        ),
        _tlv(
            0x30,
            _tlv(0x02, b"\x00") + _tlv(0x30, unknown) + _tlv(0x04, b"\x01" * 34),
        ): ErrorCode.FORMAT_UNSUPPORTED,
        _tlv(
            0x30, _tlv(0x02, b"\x00") + _tlv(0x30, x25519_oid) + _tlv(0x04, b"junk")
        ): ErrorCode.FORMAT_INVALID,
        _tlv(0x30, _tlv(0x30, x25519_oid) + _tlv(0x03, b"\x00junk")): (
            ErrorCode.FORMAT_INVALID
        ),
        # A loadable algorithm on a curve the backend does not support.
        _tlv(
            0x30,
            _tlv(
                0x30,
                _tlv(0x06, bytes.fromhex("2a8648ce3d0201"))
                + _tlv(0x06, bytes([0x2A, 3, 4])),
            )
            + _tlv(0x03, b"\x00\x04" + b"\x01" * 96),
        ): ErrorCode.FORMAT_UNSUPPORTED,
    }
    for data, code in cases.items():
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(data, password=None)
        assert _code(raised) is code
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(_tlv(0x30, _tlv(0x30, b"") + _tlv(0x04, b"")), password=b"x")
    assert _code(raised) is ErrorCode.FORMAT_INVALID


def test_only_pbes2_with_pbkdf2_is_accepted() -> None:
    pbes1 = bytes.fromhex("2a864886f70d01050a")  # pbeWithSHA1AndDES-CBC
    scrypt = bytes.fromhex("2b06010401da47040b")
    for data in (
        _encrypted(scheme=pbes1),
        _encrypted(kdf=scrypt),
        _encrypted(salt_tag=0x30),
    ):
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(data, password=PASSWORD)
        assert _code(raised) is ErrorCode.FORMAT_UNSUPPORTED
    # The rebuilt original still opens, so each refusal is the one change.
    assert _keys.parse_key(_encrypted(), password=PASSWORD).algorithm == "x25519"


def test_the_iteration_count_is_bounded_before_decryption(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for digits in (b"", b"\x80", b"\x00\x01", b"\x00", b"\x01" * 6):
        with pytest.raises(EnvelopeError) as raised:
            _keys.parse_key(_encrypted(iterations=digits), password=PASSWORD)
        assert _code(raised) is ErrorCode.FORMAT_INVALID, digits
    huge = (_keys.MAX_PBKDF2_ITERATIONS + 1).to_bytes(4, "big")
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(_encrypted(iterations=huge), password=PASSWORD)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    # A sign byte is allowed when the value needs it.
    with pytest.raises(AuthenticationError):
        _keys.parse_key(_encrypted(iterations=b"\x00\x80"), password=PASSWORD)
    monkeypatch.setattr(_keys, "MAX_PBKDF2_ITERATIONS", 2048)
    assert _keys.parse_key(ENCRYPTED_DER, password=PASSWORD).iterations == 2048
    monkeypatch.setattr(_keys, "MAX_PBKDF2_ITERATIONS", 2047)
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(ENCRYPTED_DER, password=PASSWORD)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED


def test_key_files_are_bounded() -> None:
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(b"\x30" * (_keys.MAX_KEY_FILE_BYTES + 1), password=None)
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED


# ---------------------------------------------------------------------------
# pem-der: importing


def test_a_v3_key_pair_keeps_working_as_a_v4_recipient() -> None:
    sealer = HpkeRecipientProvider()
    public = _import("x25519-public", provider=sealer)
    opener = HpkeRecipientProvider()
    private = _import("x25519-private-encrypted", provider=opener)
    assert public.key == private.key
    assert public.key.version == key_version(
        serialization.load_pem_public_key(_file("x25519-public"))  # type: ignore[arg-type]
    )
    assert public.public_key_text == private.public_key_text
    envelope = Protector(provider=sealer, policy=Policy(), primary_key=public.key).seal(
        b"payroll", context=CONTEXT
    )
    reader = Protector(provider=opener, policy=Policy(), primary_key=private.key)
    assert reader.open(envelope, context=CONTEXT) == b"payroll"
    with pytest.raises(ProviderError) as raised:
        Protector(provider=sealer, policy=Policy(), primary_key=public.key).open(
            envelope, context=CONTEXT
        )
    assert _code(raised) is ErrorCode.CAPABILITY_UNSUPPORTED


@pytest.mark.parametrize(
    ("name", "algorithm"),
    [
        ("x25519-private-encrypted", X25519_ALGORITHM),
        ("x25519-private-encrypted-der", X25519_ALGORITHM),
        ("x25519-private-unencrypted", X25519_ALGORITHM),
        ("x25519-private-unencrypted-der", X25519_ALGORITHM),
        ("x25519-public", X25519_ALGORITHM),
        ("x25519-public-der", X25519_ALGORITHM),
        ("p384-private-encrypted", P384_ALGORITHM),
        ("p384-public", P384_ALGORITHM),
    ],
)
def test_hpke_keys_are_imported_with_a_receipt(name: str, algorithm: str) -> None:
    vector = _vector(name)
    provider = HpkeRecipientProvider()
    receipt = _import(name, provider=provider)
    assert receipt.key.provider_id == DEFAULT_PROVIDER_ID
    assert receipt.key.key_id == "partner"
    assert receipt.wrapping_algorithm == algorithm
    assert receipt.fingerprint_sha256 == vector["spki_sha256"]
    assert receipt.public_key_text.startswith("cs4hpke1-")
    document = json.loads(receipt.to_json())
    assert document["schema_version"] == KEY_IMPORT_SCHEMA
    assert document["legacy_format"] == "pem-der"
    assert document["purpose"] == "hpke-recipient"
    assert document["source"] == {
        "sha256": receipt.source_sha256,
        "bytes": len(_file(name)),
        "encoding": vector["encoding"],
        "private": vector["private"],
        "encrypted": vector["encrypted"],
    }
    assert document["key"]["version"] == receipt.key.version
    assert document["source_retained"] is True
    text = receipt.to_json()
    assert VECTORS["password"] not in text and "PRIVATE" not in text
    warnings = " ".join(receipt.warnings)
    assert ("2048 PBKDF2 iterations" in warnings) is vector["encrypted"]
    assert ("unencrypted" in warnings) is (
        vector["private"] and not vector["encrypted"]
    )
    assert ("signatures" in warnings) is (algorithm == P384_ALGORITHM)
    assert ("left in place" in warnings) is vector["private"]
    assert (
        receipt.started_at <= receipt.completed_at
        and receipt.operation_id.startswith("imp_")
    )


def test_keys_an_hpke_recipient_cannot_use_are_refused() -> None:
    for name in ("ed25519-private-encrypted", "rsa-private-encrypted"):
        provider = HpkeRecipientProvider()
        with pytest.raises(ProviderError) as raised:
            _import(name, provider=provider)
        assert _code(raised) is ErrorCode.CAPABILITY_UNSUPPORTED
        assert "keys=0" in repr(provider)


def test_importing_needs_permission() -> None:
    cases = [
        ("x25519-public", _policy("csf-v2")),
        ("x25519-public", _policy("pem-der", days=-1)),
        # An unencrypted private key needs the exception grant as well.
        ("x25519-private-unencrypted", _policy("pem-der")),
        ("x25519-private-unencrypted-der", _policy("pem-der")),
    ]
    for name, policy in cases:
        provider = HpkeRecipientProvider()
        with pytest.raises(PolicyError) as raised:
            _import(name, provider=provider, policy=policy)
        assert _code(raised) is ErrorCode.LEGACY_DENIED
        assert "keys=0" in repr(provider)
    # Encrypted private keys and public keys need only pem-der.
    for name in ("x25519-private-encrypted", "x25519-public"):
        assert _import(name, policy=_policy("pem-der")).key.key_id == "partner"


def test_the_policy_limits_providers_and_algorithms() -> None:
    elsewhere = _policy(
        "pem-der", base=Policy(allowed_provider_ids=frozenset({"com.example.kms"}))
    )
    with pytest.raises(PolicyError) as raised:
        _import("x25519-public", policy=elsewhere)
    assert _code(raised) is ErrorCode.POLICY_DENIED
    here = _policy(
        "pem-der", base=Policy(allowed_provider_ids=frozenset({DEFAULT_PROVIDER_ID}))
    )
    assert _import("x25519-public", policy=here).key.key_id == "partner"
    p384_only = _policy(
        "pem-der",
        base=Policy(approved_wrapping_algorithms=frozenset({P384_ALGORITHM})),
    )
    provider = HpkeRecipientProvider()
    with pytest.raises(PolicyError) as raised:
        _import("x25519-private-encrypted", policy=p384_only, provider=provider)
    assert _code(raised) is ErrorCode.POLICY_DENIED
    assert "keys=0" in repr(provider)
    assert _import("p384-public", policy=p384_only).wrapping_algorithm == P384_ALGORITHM


def test_a_failed_import_registers_nothing() -> None:
    provider = HpkeRecipientProvider()
    with pytest.raises(AuthenticationError):
        _import("x25519-private-encrypted", provider=provider, password=b"wrong")
    with pytest.raises(ValueError, match="encrypted"):
        import_legacy_key(
            provider,
            "partner",
            _file("x25519-private-encrypted"),
            policy=_policy("pem-der"),
            purpose=HPKE,
        )
    assert "keys=0" in repr(provider)


def test_import_arguments_are_checked() -> None:
    provider = HpkeRecipientProvider()
    data = _file("x25519-public")
    policy = _policy("pem-der")
    with pytest.raises(TypeError, match="provider"):
        import_legacy_key(object(), "k", data, policy=policy, purpose=HPKE)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="policy"):
        import_legacy_key(provider, "k", data, policy=object(), purpose=HPKE)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        import_legacy_key(provider, "k", data, policy=policy, purpose="signing")
    with pytest.raises(TypeError, match="source"):
        import_legacy_key(provider, "k", "text", policy=policy, purpose=HPKE)  # type: ignore[arg-type]
    for password in ("text", b"", b"x" * 16385):
        with pytest.raises(ValueError, match="password"):
            import_legacy_key(
                provider,
                "k",
                data,
                policy=policy,
                purpose=HPKE,
                password=password,  # type: ignore[arg-type]
            )
    with pytest.raises(ValueError):
        import_legacy_key(provider, "", data, policy=policy, purpose=HPKE)
    receipt = import_legacy_key(
        provider, "k", bytearray(data), policy=policy, purpose="hpke-recipient"
    )
    assert receipt.purpose == "hpke-recipient"
    assert receipt.public_key_text == public_key_text(
        serialization.load_pem_public_key(data)  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------------------
# local-keystore


def _keystore(root: Path, index: int) -> Path:
    directory = root / f"keystore-{index}"
    directory.mkdir(parents=True)
    for name, text in VECTORS["keystores"][index]["files"].items():
        (directory / name).write_bytes(text.encode("utf-8"))
    return directory


@pytest.mark.parametrize("index", [0, 1], ids=["3.0.0", "baseline"])
def test_v3_keystores_are_inventoried(tmp_path: Path, index: int) -> None:
    keystore = VECTORS["keystores"][index]
    known = keystore["entries"]
    inventory = inventory_keystore(
        _keystore(tmp_path, index), policy=_policy("local-keystore")
    )
    entries = {entry.key_id: entry for entry in inventory.entries}
    assert set(entries) == {item["key_id"] for item in known.values()}
    released = index == 0

    signing = entries[known["ed25519-protected"]["key_id"]]
    assert (signing.status, signing.encrypted, signing.verified) == (
        "listed",
        True,
        False,
    )
    assert (signing.v3_type, signing.v4_use, signing.algorithm) == (
        "ed25519",
        "none",
        None,
    )
    assert signing.fingerprint_sha256 == known["ed25519-protected"]["spki_sha256"]
    expected = {"metadata-unverified", "weak-key-encryption"}
    if released:
        # 3.0.0 stored the password next to the key it protects.
        expected.add("password-in-metadata")
    assert set(signing.findings) == expected
    assert set(entries[known["rsa-protected"]["key_id"]].findings) == expected

    plain = entries[known["ecdsa-p384-unprotected"]["key_id"]]
    assert (plain.encrypted, plain.verified, plain.algorithm) == (
        False,
        True,
        "ec-p384",
    )
    assert plain.fingerprint_sha256 == known["ecdsa-p384-unprotected"]["spki_sha256"]
    # HPKE accepts P-384, but this key signed in v3: it is never a recipient.
    assert (plain.v3_type, plain.v4_use) == ("ecdsa", "none")
    assert plain.findings == ("unencrypted-private-key",)

    ecies = entries["ecies-recipient"]
    assert (ecies.v3_type, ecies.v4_use, ecies.encrypted) == ("x25519", "unknown", True)

    document = json.loads(inventory.to_json())
    assert document["schema_version"] == INVENTORY_SCHEMA
    assert document["legacy_format"] == "local-keystore"
    assert document["summary"] == {
        "listed": 4,
        "quarantined": 0,
        "ignored": 0,
        "unencrypted": 1,
        "password_in_metadata": 2 if released else 0,
        "hpke_recipients": 0,
    }
    text = inventory.to_json()
    assert VECTORS["password"] not in text
    assert "release signing" not in text and "name" not in document["entries"][0]
    assert inventory.operation_id.startswith("inv_")


def test_names_are_reported_only_on_request(tmp_path: Path) -> None:
    inventory = inventory_keystore(
        _keystore(tmp_path, 1), policy=_policy("local-keystore"), include_names=True
    )
    names = {entry.name for entry in inventory.entries}
    assert {"release signing", "api tokens", "legacy unwrap"} <= names
    assert "release signing" in inventory.to_json()


def test_an_inventory_imports_nothing_and_matches_an_import(tmp_path: Path) -> None:
    directory = _keystore(tmp_path, 0)
    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    inventory_keystore(directory, policy=_policy("local-keystore"))
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before
    # The unknown X25519 entry is resolved by importing it with its password.
    receipt = import_legacy_key(
        HpkeRecipientProvider(),
        "ecies-recipient",
        before["ecies-recipient.pem"],
        policy=_policy("pem-der"),
        purpose=HPKE,
        password=PASSWORD,
    )
    known = VECTORS["keystores"][0]["entries"]["x25519-imported"]
    assert receipt.fingerprint_sha256 == known["spki_sha256"]


def test_inventory_needs_permission(tmp_path: Path) -> None:
    for policy in (_policy("pem-der"), _policy("local-keystore", days=-1)):
        with pytest.raises(PolicyError) as raised:
            inventory_keystore(_keystore(tmp_path / str(id(policy)), 0), policy=policy)
        assert _code(raised) is ErrorCode.LEGACY_DENIED
    with pytest.raises(TypeError, match="policy"):
        inventory_keystore(tmp_path, policy=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="include_names"):
        inventory_keystore(
            tmp_path,
            policy=_policy("local-keystore"),
            include_names=1,  # type: ignore[arg-type]
        )


def _unencrypted_x25519() -> bytes:
    return _file("x25519-private-unencrypted")


def _write(directory: Path, name: str, data: bytes | str) -> None:
    (directory / name).write_bytes(data.encode() if isinstance(data, str) else data)


def _inventory(directory: Path) -> dict[str | None, Any]:
    inventory = inventory_keystore(directory, policy=_policy("local-keystore"))
    return {entry.key_id or entry.name_sha256: entry for entry in inventory.entries}


def test_untrusted_entries_are_quarantined(tmp_path: Path) -> None:
    broken = _tlv(
        0x30,
        _tlv(0x02, b"\x00")
        + _tlv(0x30, _tlv(0x06, bytes([0x2B, 0x65, 0x6E])))
        + _tlv(0x04, b"junk"),
    )
    _write(tmp_path, "bad name!.pem", _unencrypted_x25519())
    _write(tmp_path, "orphan.json", "{}")
    (tmp_path / "folder.pem").mkdir()
    _write(tmp_path, "big.pem", b"x" * (_keys.MAX_KEYSTORE_FILE_BYTES + 1))
    _write(tmp_path, "public.pem", _file("x25519-public"))
    _write(tmp_path, "der.pem", _file("x25519-private-unencrypted-der"))
    _write(tmp_path, "garbage.pem", "not a key")
    _write(tmp_path, "broken.pem", _pem("PRIVATE KEY", broken))
    _write(tmp_path, "readme.txt", "notes")
    _write(tmp_path, "noext", "x")
    entries = _inventory(tmp_path)
    reasons = {
        key: entry.reason for key, entry in entries.items() if entry.status != "listed"
    }
    name_digest = __import__("hashlib").sha256(b"bad name!").hexdigest()
    assert reasons == {
        name_digest: "name-not-allowed",
        "orphan": "metadata-without-key",
        "folder": "not-a-regular-file",
        "big": "too-large",
        "public": "not-a-private-key",
        "der": "not-a-private-key",
        "garbage": "not-a-private-key",
        "broken": "key-invalid",
    }
    assert entries[name_digest].key_id is None
    inventory = inventory_keystore(tmp_path, policy=_policy("local-keystore"))
    assert json.loads(inventory.to_json())["summary"]["ignored"] == 2
    assert json.loads(inventory.to_json())["summary"]["quarantined"] == 8


def test_links_are_never_followed(tmp_path: Path) -> None:
    target = tmp_path / "outside.pem"
    target.write_bytes(_unencrypted_x25519())
    keystore = tmp_path / "keys"
    keystore.mkdir()
    try:
        os.symlink(target, keystore / "linked.pem")
    except OSError:
        pytest.skip("symbolic links need a privilege this account lacks")
    assert _inventory(keystore)["linked"].reason == "not-a-regular-file"


def test_metadata_is_validated(tmp_path: Path) -> None:
    key = _unencrypted_x25519()
    fingerprint = _vector("x25519-private-unencrypted")["spki_sha256"]
    metadata: dict[str, bytes | str | None] = {
        "missing": None,
        "garbled": "{not json",
        "array": "[]",
        "duplicated": '{"type": "x25519", "type": "rsa"}',
        "nan": '{"name": NaN}',
        "deep": "[" * 100_000 + "]" * 100_000,
        "binary": b"\xff\xfe",
        "upper": '{"type": "X25519"}',
        "numeric": '{"type": 5}',
        "short": '{"fingerprint": "abc"}',
        "stamp": '{"created": "yesterday"}',
        "long-stamp": json.dumps({"created": "2026-01-01" + " " * 60}),
        "number-stamp": '{"created": 5}',
        "flag": '{"encrypted": "no"}',
        "label": '{"name": 5}',
        "long-label": json.dumps({"name": "x" * 257}),
        "extra": '{"type": "x25519", "rotated": true}',
        "signing": '{"type": "ecdsa"}',
        "foreign": json.dumps({"fingerprint": "0" * 64}),
        "claims-encrypted": '{"encrypted": true}',
        "good": json.dumps(
            {
                "name": "partner",
                "type": "x25519",
                "created": "2026-01-01T00:00:00+00:00",
                "fingerprint": fingerprint,
                "encrypted": False,
            }
        ),
    }
    for stem, document in metadata.items():
        _write(tmp_path, f"{stem}.pem", key)
        if document is not None:
            _write(tmp_path, f"{stem}.json", document)
    (tmp_path / "folder-meta.pem").write_bytes(key)
    (tmp_path / "folder-meta.json").mkdir()
    entries = _inventory(tmp_path)
    findings = {stem: set(entry.findings) for stem, entry in entries.items()}
    base = {"unencrypted-private-key"}
    invalid = base | {"metadata-invalid"}
    for stem in (
        "garbled",
        "array",
        "duplicated",
        "nan",
        "deep",
        "binary",
        "upper",
        "numeric",
        "short",
        "stamp",
        "long-stamp",
        "number-stamp",
        "flag",
        "label",
        "long-label",
        "folder-meta",
    ):
        assert findings[stem] == invalid, stem
        assert entries[stem].v4_use == "hpke-recipient", stem
    assert findings["missing"] == base | {"metadata-missing"}
    assert findings["extra"] == base | {"unknown-metadata-fields"}
    assert findings["signing"] == base | {"metadata-mismatch"}
    assert entries["signing"].v4_use == "none"
    assert findings["foreign"] == base | {"metadata-mismatch"}
    assert entries["foreign"].fingerprint_sha256 == fingerprint
    assert findings["claims-encrypted"] == base | {"metadata-mismatch"}
    assert findings["good"] == base
    good = entries["good"]
    assert (good.v4_use, good.algorithm, good.verified, good.created) == (
        "hpke-recipient",
        "x25519",
        True,
        "2026-01-01T00:00:00+00:00",
    )


def test_encrypted_key_files_are_judged_without_a_password(tmp_path: Path) -> None:
    pbes1 = bytes.fromhex("2a864886f70d01050a")
    strong = (_keys.WEAK_PBKDF2_ITERATIONS).to_bytes(3, "big")
    _write(tmp_path, "weak.pem", _pem("ENCRYPTED PRIVATE KEY", ENCRYPTED_DER))
    _write(
        tmp_path,
        "strong.pem",
        _pem("ENCRYPTED PRIVATE KEY", _encrypted(iterations=strong)),
    )
    _write(tmp_path, "old.pem", _pem("ENCRYPTED PRIVATE KEY", _encrypted(scheme=pbes1)))
    _write(tmp_path, "unflagged.pem", _pem("ENCRYPTED PRIVATE KEY", ENCRYPTED_DER))
    _write(tmp_path, "unflagged.json", '{"encrypted": false}')
    entries = _inventory(tmp_path)
    unverified = {"metadata-missing", "metadata-unverified"}
    assert set(entries["weak"].findings) == unverified | {"weak-key-encryption"}
    assert set(entries["strong"].findings) == unverified
    assert set(entries["old"].findings) == unverified | {"unsupported-key-encryption"}
    assert set(entries["unflagged"].findings) == {
        "metadata-unverified",
        "metadata-mismatch",
        "weak-key-encryption",
    }
    assert all(entry.v4_use == "unknown" for entry in entries.values())


def test_races_and_io_failures_quarantine_the_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _unencrypted_x25519()
    _write(tmp_path, "subject.pem", key)
    real_lstat, real_fstat, real_open, real_read = os.lstat, os.fstat, os.open, os.read

    def swapped(descriptor: int) -> Any:
        result = real_fstat(descriptor)
        return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino + 1)

    def failing(*_: Any, **__: Any) -> Any:
        raise OSError("failed")

    def reparse(path: Any) -> Any:
        result = real_lstat(path)
        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_file_attributes=0x400,
            st_dev=result.st_dev,
            st_ino=result.st_ino,
        )

    cases = [
        ("fstat", swapped, "changed-while-read"),
        ("fstat", failing, "unreadable"),
        ("open", failing, "unreadable"),
        ("lstat", failing, "unreadable"),
        ("read", failing, "unreadable"),
        ("lstat", reparse, "not-a-regular-file"),
    ]
    originals = {
        "lstat": real_lstat,
        "fstat": real_fstat,
        "open": real_open,
        "read": real_read,
    }
    for name, replacement, reason in cases:
        # The reader uses the os module itself; the patch lasts one call.
        monkeypatch.setattr(os, name, replacement)
        assert _inventory(tmp_path)["subject"].reason == reason, (name, reason)
        monkeypatch.setattr(os, name, originals[name])
    assert _inventory(tmp_path)["subject"].status == "listed"


def test_the_directory_itself_is_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(OperationalError) as failed:
        inventory_keystore(tmp_path / "absent", policy=_policy("local-keystore"))
    assert _code(failed) is ErrorCode.IO_FAILED
    for index in range(3):
        _write(tmp_path, f"k{index}.pem", _unencrypted_x25519())
    monkeypatch.setattr(_keys, "MAX_KEYSTORE_ENTRIES", 2)
    with pytest.raises(EnvelopeError) as raised:
        inventory_keystore(tmp_path, policy=_policy("local-keystore"))
    assert _code(raised) is ErrorCode.LIMIT_EXCEEDED
    monkeypatch.setattr(_keys, "MAX_KEYSTORE_ENTRIES", 3)
    assert (
        len(inventory_keystore(tmp_path, policy=_policy("local-keystore")).entries) == 3
    )


def test_an_empty_keystore_has_an_empty_inventory(tmp_path: Path) -> None:
    inventory = inventory_keystore(tmp_path, policy=_policy("local-keystore"))
    assert inventory.entries == () and inventory.ignored_entries == 0
    assert json.loads(inventory.to_json())["summary"]["listed"] == 0


# ---------------------------------------------------------------------------
# Blind review (RFC-0035): MIG-1


def _huge_rsa_pkcs8(prime_bits: int) -> bytes:
    """An RSA key whose 'primes' would take OpenSSL hours to check."""

    def integer(value: int) -> bytes:
        return _tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))

    # Odd numbers with no small factor survive trial division, so a
    # consistency check would run full primality tests on them.
    rough = (1 << (prime_bits - 1)) | 1
    while any(rough % small == 0 for small in (3, 5, 7, 11, 13, 17, 19, 23)):
        rough += 2
    rsa_key = _tlv(
        0x30,
        b"".join(
            integer(value)
            for value in (0, 15, 65537, 3, rough, rough + 2 * 3 * 5 * 7, 1, 1, 1)
        ),
    )
    rsa_oid = _tlv(0x06, bytes.fromhex("2a864886f70d010101"))
    algorithm = _tlv(0x30, rsa_oid + _tlv(0x05, b""))
    return _tlv(0x30, _tlv(0x02, bytes(1)) + algorithm + _tlv(0x04, rsa_key))


def test_a_crafted_rsa_key_costs_no_more_than_any_other(tmp_path: Path) -> None:
    """MIG-1: RSA keys load without OpenSSL's primality-testing check."""
    import time

    key_file = _pem("PRIVATE KEY", _huge_rsa_pkcs8(24576))
    (tmp_path / "huge.pem").write_bytes(key_file)
    started = time.perf_counter()
    entry = _inventory(tmp_path)["huge"]
    with pytest.raises(ProviderError) as refused:
        _import_bytes(key_file, _policy("pem-der", UNENCRYPTED_KEY_GRANT))
    assert time.perf_counter() - started < 5
    assert entry.status == "listed" and entry.algorithm == "rsa-4"
    assert _code(refused) is ErrorCode.CAPABILITY_UNSUPPORTED


def test_only_cheaply_loaded_key_types_are_loaded(tmp_path: Path) -> None:
    dsa_key = dsa.generate_private_key(key_size=1024).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write(tmp_path, "dsa.pem", _pem("PRIVATE KEY", dsa_key))
    assert _inventory(tmp_path)["dsa"].reason == "unsupported-key-type"
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(dsa_key, password=None)
    assert _code(raised) is ErrorCode.FORMAT_UNSUPPORTED
    public = (
        dsa.generate_private_key(key_size=1024)
        .public_key()
        .public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(EnvelopeError) as raised:
        _keys.parse_key(public, password=None)
    assert _code(raised) is ErrorCode.FORMAT_UNSUPPORTED


def _import_bytes(data: bytes, policy: Policy) -> Any:
    return import_legacy_key(
        HpkeRecipientProvider(), "partner", data, policy=policy, purpose=HPKE
    )


def test_created_is_a_strict_timestamp(tmp_path: Path) -> None:
    """MIG-5: fromisoformat accepts any separator; the inventory does not."""
    key = _unencrypted_x25519()
    for index, created in enumerate(
        (
            "2026-01-01\u202e00:00:00+00:00",
            "2026-01-01\u009b00:00:00+00:00",
            "2026-01-01\n00:00:00+00:00",
            "2026-01-01 00:00:00",
            "2026-01-01",
            "2026-13-45T00:00:00",
        )
    ):
        _write(tmp_path, f"k{index}.pem", key)
        _write(tmp_path, f"k{index}.json", json.dumps({"created": created}))
    _write(tmp_path, "good.pem", key)
    _write(
        tmp_path,
        "good.json",
        json.dumps({"created": "2026-01-01T00:00:00.123456+00:00"}),
    )
    entries = _inventory(tmp_path)
    for index in range(6):
        entry = entries[f"k{index}"]
        assert entry.created is None and "metadata-invalid" in entry.findings
    assert entries["good"].created == "2026-01-01T00:00:00.123456+00:00"
