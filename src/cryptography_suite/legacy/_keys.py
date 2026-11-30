"""Readers for v3 key material (RFC-0008, RFC-0034).

Two key-material formats came out of v3:

* ``pem-der``: one key per file, PKCS #8 private keys (encrypted or not) and
  SubjectPublicKeyInfo public keys, as ``serialize_private_key``,
  ``serialize_public_key``, and ``utils.to_pem`` wrote them in PEM. The same
  structures in DER are accepted. The structure is identified from the PEM
  label or the outer DER shape, and exactly one parser runs; nothing is
  retried as another structure. Encrypted keys must use PBES2 with PBKDF2,
  the scheme v3 wrote, and their iteration count is bounded before any
  decryption is attempted.
* ``local-keystore``: a directory of ``<key id>.pem`` files with
  ``<key id>.json`` metadata. It is read for an inventory only: no private
  key is decrypted, and no secret leaves the reader. Unencrypted keys are
  parsed to verify their type and fingerprint; encrypted keys are described
  by their metadata, which is reported as unverified.

Everything read here is untrusted (threat-model boundary B8). Before an
unencrypted key is loaded, its algorithm identifier is read from the DER, and
only algorithms whose loading costs little are loaded; RSA keys are loaded
without OpenSSL's consistency check, whose primality tests on crafted
"primes" can take hours (RFC-0035 MIG-1). Only the public key of a v3 key is
ever used, so the check proves nothing the import or inventory needs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from cryptography.exceptions import InternalError, UnsupportedAlgorithm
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

from ..errors import AuthenticationError, EnvelopeError, ErrorCode, OperationalError

#: Largest key file :func:`parse_key` reads; v3 key files are a few KiB.
MAX_KEY_FILE_BYTES: Final = 64 * 1024
#: Largest keystore file the inventory reads (RFC-0008).
MAX_KEYSTORE_FILE_BYTES: Final = 1024 * 1024
#: Most directory entries the inventory examines.
MAX_KEYSTORE_ENTRIES: Final = 10_000
#: Highest PBKDF2 iteration count a key file may demand.
MAX_PBKDF2_ITERATIONS: Final = 10_000_000
#: Below this, a key file's encryption is reported as weak (OWASP 2023 for
#: PBKDF2-HMAC-SHA256). v3 wrote 2,048.
WEAK_PBKDF2_ITERATIONS: Final = 600_000
#: Algorithms an HPKE recipient accepts (RFC-0012).
HPKE_ALGORITHMS: Final = frozenset({"x25519", "ec-p384"})

_PEM_LABELS: Final = {
    "PRIVATE KEY": "private",
    "ENCRYPTED PRIVATE KEY": "encrypted",
    "PUBLIC KEY": "public",
}
_PEM_BEGIN: Final = b"-----BEGIN "
_SEQUENCE: Final = 0x30
_INTEGER: Final = 0x02
_OCTET_STRING: Final = 0x04
_BIT_STRING: Final = 0x03
_OID: Final = 0x06
_PBES2: Final = bytes.fromhex("2a864886f70d01050d")
_PBKDF2: Final = bytes.fromhex("2a864886f70d01050c")
# Algorithms that load in bounded time: X25519, X448, Ed25519, Ed448, EC on
# a named curve (explicit curves are refused by the backend), and RSA, loaded
# without its consistency check.
_LOADABLE_ALGORITHMS: Final = frozenset(
    bytes.fromhex(oid)
    for oid in (
        "2b656e",
        "2b656f",
        "2b6570",
        "2b6571",
        "2a8648ce3d0201",
        "2a864886f70d010101",
    )
)
_CURVES: Final = {
    "secp256r1": "ec-p256",
    "secp384r1": "ec-p384",
    "secp521r1": "ec-p521",
}
_KEY_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_V3_TYPE: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_FINGERPRINT: Final = re.compile(r"[0-9a-f]{64}")
# What v3 wrote: datetime.isoformat() in UTC. fromisoformat alone accepts any
# character as the separator, which the inventory would echo (MIG-5).
_TIMESTAMP: Final = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?"
)
# v3 used these key types for signatures and RSA decryption; v4 has no local
# provider for them, and a signing key is never made a recipient.
_NOT_RECIPIENTS: Final = frozenset({"ed25519", "ecdsa", "rsa"})
_FAMILIES: Final = {
    "ed25519": ("ed25519",),
    "ecdsa": ("ec-",),
    "rsa": ("rsa-",),
    "x25519": ("x25519",),
}
_KNOWN_METADATA: Final = frozenset(
    {"name", "type", "created", "fingerprint", "encrypted", "password"}
)
_REPARSE_POINT: Final = 0x400


def _invalid() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_INVALID)


def _unsupported() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)


# -- DER ---------------------------------------------------------------------


def _tlv(der: bytes, offset: int, end: int, tag: int) -> tuple[int, int]:
    """The content bounds of the element at ``offset``, which must be ``tag``."""
    if offset + 2 > end:
        raise _invalid()
    if der[offset] != tag:
        raise _unsupported()
    first = der[offset + 1]
    start = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        # A key file is at most 64 KiB, so three length bytes always suffice;
        # zero is BER's indefinite form, which DER forbids.
        if not 1 <= count <= 3 or start + count > end:
            raise _invalid()
        length = int.from_bytes(der[start : start + count], "big")
        start += count
    if start + length > end:
        raise _invalid()
    return start, start + length


def _structure(der: bytes) -> str:
    """Identify PKCS #8, encrypted PKCS #8, or SubjectPublicKeyInfo."""
    if der[:1] != bytes([_SEQUENCE]):
        raise _invalid()
    start, end = _tlv(der, 0, len(der), _SEQUENCE)
    if end != len(der) or start == end:
        raise _invalid()
    if der[start] == _INTEGER:
        # PrivateKeyInfo: version, algorithm, privateKey. PKCS #1 and SEC 1
        # keys also start with an integer and are refused here.
        _, after_version = _tlv(der, start, end, _INTEGER)
        _, after_algorithm = _tlv(der, after_version, end, _SEQUENCE)
        _tlv(der, after_algorithm, end, _OCTET_STRING)
        return "private"
    _, after_algorithm = _tlv(der, start, end, _SEQUENCE)
    if after_algorithm >= end:
        raise _invalid()
    if der[after_algorithm] == _OCTET_STRING:
        return "encrypted"
    if der[after_algorithm] == _BIT_STRING:
        return "public"
    raise _unsupported()


def _algorithm(der: bytes, structure: str) -> bytes:
    """The algorithm identifier of a PKCS #8 or SubjectPublicKeyInfo key."""
    end = len(der)
    start, _ = _tlv(der, 0, end, _SEQUENCE)
    if structure == "private":
        _, start = _tlv(der, start, end, _INTEGER)
    algorithm, algorithm_end = _tlv(der, start, end, _SEQUENCE)
    oid, oid_end = _tlv(der, algorithm, algorithm_end, _OID)
    return der[oid:oid_end]


def _load_private(der: bytes, password: bytes | None) -> Any:
    """Load a PKCS #8 key in bounded time (see the module docstring)."""
    return serialization.load_der_private_key(
        der, password=password, unsafe_skip_rsa_key_validation=True
    )


def _pbkdf2_iterations(der: bytes) -> int:
    """The PBKDF2 iteration count of a PBES2-encrypted PKCS #8 key.

    Any other scheme is ``FORMAT_UNSUPPORTED``: v3 wrote only PBES2 with
    PBKDF2, and reading the count first keeps a crafted file from demanding
    unbounded work.
    """
    end = len(der)
    start, _ = _tlv(der, 0, end, _SEQUENCE)
    algorithm, algorithm_end = _tlv(der, start, end, _SEQUENCE)
    oid, oid_end = _tlv(der, algorithm, algorithm_end, _OID)
    if der[oid:oid_end] != _PBES2:
        raise _unsupported()
    parameters, parameters_end = _tlv(der, oid_end, algorithm_end, _SEQUENCE)
    kdf, kdf_end = _tlv(der, parameters, parameters_end, _SEQUENCE)
    kdf_oid, kdf_oid_end = _tlv(der, kdf, kdf_end, _OID)
    if der[kdf_oid:kdf_oid_end] != _PBKDF2:
        raise _unsupported()
    pbkdf2, pbkdf2_end = _tlv(der, kdf_oid_end, kdf_end, _SEQUENCE)
    _, salt_end = _tlv(der, pbkdf2, pbkdf2_end, _OCTET_STRING)
    count, count_end = _tlv(der, salt_end, pbkdf2_end, _INTEGER)
    digits = der[count:count_end]
    # A positive, minimally encoded DER integer of at most four value bytes
    # (five with the sign byte).
    if (
        not 1 <= len(digits) <= 5
        or digits[0] & 0x80
        or (len(digits) > 1 and digits[0] == 0 and not digits[1] & 0x80)
    ):
        raise _invalid()
    iterations = int.from_bytes(digits, "big")
    if iterations == 0:
        raise _invalid()
    if iterations > MAX_PBKDF2_ITERATIONS:
        raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
    return iterations


# -- PEM and keys ------------------------------------------------------------


def key_structure(data: bytes) -> tuple[str, str, bytes]:
    """Identify a key file: ``(encoding, structure, der)``.

    ``encoding`` is ``pem`` or ``der``; ``structure`` is ``private``,
    ``encrypted``, or ``public``. A PEM file holds exactly one block, with a
    PKCS #8 or SubjectPublicKeyInfo label, no headers, and strict Base64; its
    content must have the structure its label names.
    """
    if len(data) > MAX_KEY_FILE_BYTES:
        raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
    if not data.startswith(_PEM_BEGIN):
        return "der", _structure(data), data
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise _invalid() from None
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 3:
        raise _invalid()
    begin, *body, end = lines
    label = begin.removeprefix("-----BEGIN ").removesuffix("-----")
    if begin != f"-----BEGIN {label}-----" or end != f"-----END {label}-----":
        raise _invalid()
    if label not in _PEM_LABELS:
        raise _unsupported()
    text = "".join(body)
    if not text or any(not line or len(line) > 76 or ":" in line for line in body):
        raise _invalid()
    try:
        der = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise _invalid() from None
    structure = _structure(der)
    if structure != _PEM_LABELS[label]:
        raise _invalid()
    return "pem", structure, der


def algorithm_name(public_key: object) -> str:
    """A short name for a key's algorithm, such as ``x25519`` or ``rsa-2048``."""
    if isinstance(public_key, x25519.X25519PublicKey):
        return "x25519"
    if isinstance(public_key, x448.X448PublicKey):
        return "x448"
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "ed448"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return _CURVES.get(public_key.curve.name, "ec-" + public_key.curve.name)
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"rsa-{public_key.key_size}"
    if isinstance(public_key, dsa.DSAPublicKey):
        return f"dsa-{public_key.key_size}"
    return "other"


def fingerprint(public_key: Any) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo: v3's key fingerprint."""
    der: bytes = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


@dataclass(frozen=True)
class ParsedKey:
    """A key read from a ``pem-der`` file. Internal to the migration path."""

    encoding: str
    structure: str
    private_key: Any
    public_key: Any
    algorithm: str
    fingerprint: str
    iterations: int | None

    @property
    def private(self) -> bool:
        return self.structure != "public"

    @property
    def encrypted(self) -> bool:
        return self.structure == "encrypted"


def parse_key(data: bytes, *, password: bytes | None) -> ParsedKey:
    """Read one ``pem-der`` key.

    Raises:
        ValueError: A password was missing for an encrypted key, or given
            for a key that is not encrypted.
        AuthenticationError: The password does not decrypt the key.
        EnvelopeError: The file is malformed, of another structure or
            scheme, or too large.
    """
    encoding, structure, der = key_structure(data)
    iterations = None
    if structure == "encrypted":
        if password is None:
            raise ValueError("this key is encrypted: supply its password")
        iterations = _pbkdf2_iterations(der)
    else:
        if password is not None:
            raise ValueError("this key is not encrypted; do not supply a password")
        if _algorithm(der, structure) not in _LOADABLE_ALGORITHMS:
            raise _unsupported()
    private_key: Any = None
    try:
        if structure == "public":
            public_key: Any = serialization.load_der_public_key(der)
        else:
            private_key = _load_private(der, password)
            public_key = private_key.public_key()
    except UnsupportedAlgorithm:
        raise _unsupported() from None
    except (TypeError, ValueError, InternalError):
        # The library's message can describe the key or the password; it is
        # replaced, not chained. A wrong password and changed encrypted bytes
        # cannot be told apart. OpenSSL reports a raw key of the wrong length
        # (X25519, Ed25519) as an internal error, found by fuzzing.
        if structure == "encrypted":
            raise AuthenticationError() from None
        raise _invalid() from None
    return ParsedKey(
        encoding=encoding,
        structure=structure,
        private_key=private_key,
        public_key=public_key,
        algorithm=algorithm_name(public_key),
        fingerprint=fingerprint(public_key),
        iterations=iterations,
    )


# -- local keystore ----------------------------------------------------------


@dataclass(frozen=True)
class KeystoreEntry:
    """One key of a v3 local keystore, as the inventory found it.

    ``status`` is ``listed`` or ``quarantined``; a quarantined entry has a
    ``reason`` and nothing else read from it. ``algorithm`` and
    ``fingerprint_sha256`` are ``verified`` when they come from an
    unencrypted key itself; otherwise the fingerprint is the metadata's
    claim. ``v4_use`` is ``hpke-recipient``, ``none``, or ``unknown`` (an
    encrypted key whose metadata does not say). ``findings`` are stable codes
    (RFC-0034). ``key_id`` is the file name without ``.pem``; an entry whose
    name is not an allowed identifier is reported by ``name_sha256``
    instead, so an untrusted name is never echoed.
    """

    key_id: str | None
    status: str
    reason: str | None = None
    name_sha256: str | None = None
    file_sha256: str | None = None
    file_bytes: int | None = None
    encrypted: bool | None = None
    algorithm: str | None = None
    fingerprint_sha256: str | None = None
    verified: bool = False
    v3_type: str | None = None
    created: str | None = None
    name: str | None = None
    v4_use: str | None = None
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "key_id": self.key_id,
            "status": self.status,
            "reason": self.reason,
            "name_sha256": self.name_sha256,
            "file": None
            if self.file_sha256 is None
            else {"sha256": self.file_sha256, "bytes": self.file_bytes},
            "encrypted": self.encrypted,
            "algorithm": self.algorithm,
            "fingerprint_sha256": self.fingerprint_sha256,
            "verified": self.verified,
            "v3_type": self.v3_type,
            "created": self.created,
            "v4_use": self.v4_use,
            "findings": list(self.findings),
        }
        if self.name is not None:
            document["name"] = self.name
        return document


class _Quarantine(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _read_regular(path: str, limit: int) -> bytes:
    """Read a regular file without following a link, or quarantine it."""
    try:
        before = os.lstat(path)
    except OSError:
        raise _Quarantine("unreadable") from None
    if (
        not stat.S_ISREG(before.st_mode)
        or getattr(before, "st_file_attributes", 0) & _REPARSE_POINT
    ):
        raise _Quarantine("not-a-regular-file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise _Quarantine("unreadable") from None
    try:
        opened = os.fstat(descriptor)
        # Replaced between the check and the open: a race, not a key.
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise _Quarantine("changed-while-read")
        data = b""
        while len(data) <= limit:
            piece = os.read(descriptor, min(64 * 1024, limit + 1 - len(data)))
            if not piece:
                break
            data += piece
    except OSError:
        raise _Quarantine("unreadable") from None
    finally:
        os.close(descriptor)
    if len(data) > limit:
        raise _Quarantine("too-large")
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate field")
    return document


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


@dataclass(frozen=True)
class _Metadata:
    v3_type: str | None
    fingerprint: str | None
    created: str | None
    encrypted: bool | None
    name: str | None
    findings: tuple[str, ...]


def _metadata(raw: bytes) -> _Metadata:
    """Validate v3 metadata; a password in it is noted, never read."""
    invalid = _Metadata(None, None, None, None, None, ("metadata-invalid",))
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constants,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return invalid
    if not isinstance(document, dict):
        return invalid
    findings: list[str] = []
    if "password" in document:
        findings.append("password-in-metadata")
    if set(document) - _KNOWN_METADATA:
        findings.append("unknown-metadata-fields")
    v3_type = document.get("type")
    fingerprint_value = document.get("fingerprint")
    created = document.get("created")
    encrypted = document.get("encrypted")
    name = document.get("name")
    if (
        (v3_type is not None and not _matches(_V3_TYPE, v3_type))
        or (
            fingerprint_value is not None
            and not _matches(_FINGERPRINT, fingerprint_value)
        )
        or (created is not None and not _timestamp(created))
        or (encrypted is not None and type(encrypted) is not bool)
        or (name is not None and (type(name) is not str or len(name) > 256))
    ):
        return _Metadata(None, None, None, None, None, (*findings, "metadata-invalid"))
    return _Metadata(
        v3_type, fingerprint_value, created, encrypted, name, tuple(findings)
    )


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _timestamp(value: object) -> bool:
    if type(value) is not str or _TIMESTAMP.fullmatch(value) is None:
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _describe(
    key_id: str,
    pem: bytes,
    metadata: _Metadata | None,
    *,
    include_names: bool,
) -> KeystoreEntry:
    try:
        encoding, structure, der = key_structure(pem)
    except EnvelopeError:
        raise _Quarantine("not-a-private-key") from None
    if encoding != "pem" or structure == "public":
        raise _Quarantine("not-a-private-key")
    findings = set() if metadata is None else set(metadata.findings)
    if metadata is None:
        findings.add("metadata-missing")
        metadata = _Metadata(None, None, None, None, None, ())
    v3_type = metadata.v3_type
    encrypted = structure == "encrypted"
    if metadata.encrypted is not None and metadata.encrypted != encrypted:
        findings.add("metadata-mismatch")
    algorithm = None
    claimed = metadata.fingerprint
    if encrypted:
        findings.add("metadata-unverified")
        try:
            if _pbkdf2_iterations(der) < WEAK_PBKDF2_ITERATIONS:
                findings.add("weak-key-encryption")
        except EnvelopeError:
            findings.add("unsupported-key-encryption")
        use = "none" if v3_type in _NOT_RECIPIENTS else "unknown"
    else:
        findings.add("unencrypted-private-key")
        try:
            if _algorithm(der, structure) not in _LOADABLE_ALGORITHMS:
                raise _Quarantine("unsupported-key-type")
            key = _load_private(der, None)
        except (EnvelopeError, TypeError, ValueError, UnsupportedAlgorithm):
            raise _Quarantine("key-invalid") from None
        algorithm = algorithm_name(key.public_key())
        actual = fingerprint(key.public_key())
        if (claimed is not None and claimed != actual) or (
            v3_type in _FAMILIES and not algorithm.startswith(_FAMILIES[v3_type])
        ):
            findings.add("metadata-mismatch")
        claimed = actual
        use = (
            "hpke-recipient"
            if algorithm in HPKE_ALGORITHMS and v3_type not in _NOT_RECIPIENTS
            else "none"
        )
    return KeystoreEntry(
        key_id=key_id,
        status="listed",
        file_sha256=hashlib.sha256(pem).hexdigest(),
        file_bytes=len(pem),
        encrypted=encrypted,
        algorithm=algorithm,
        fingerprint_sha256=claimed,
        verified=not encrypted,
        v3_type=v3_type,
        created=metadata.created,
        name=metadata.name if include_names else None,
        v4_use=use,
        findings=tuple(sorted(findings)),
    )


def read_keystore(
    directory: str | os.PathLike[str], *, include_names: bool = False
) -> tuple[tuple[KeystoreEntry, ...], int]:
    """Inventory a v3 local keystore: its entries and how many were ignored.

    Only ``*.pem`` and ``*.json`` entries of the directory itself are
    examined; anything else is counted as ignored. Links and other
    non-regular files are quarantined, never followed.
    """
    root = os.fspath(directory)
    groups: dict[str, dict[str, str]] = {}
    ignored = 0
    try:
        with os.scandir(root) as listing:
            for count, item in enumerate(listing):
                if count >= MAX_KEYSTORE_ENTRIES:
                    raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
                stem, dot, suffix = item.name.rpartition(".")
                if not dot or suffix not in ("pem", "json"):
                    ignored += 1
                    continue
                groups.setdefault(stem, {})[suffix] = item.path
    except OSError:
        raise OperationalError(ErrorCode.IO_FAILED) from None
    entries = [
        _entry(stem, files, include_names=include_names)
        for stem, files in groups.items()
    ]
    entries.sort(key=lambda entry: (entry.key_id or "", entry.name_sha256 or ""))
    return tuple(entries), ignored


def _entry(stem: str, files: dict[str, str], *, include_names: bool) -> KeystoreEntry:
    if _KEY_ID.fullmatch(stem) is None:
        digest = hashlib.sha256(stem.encode("utf-8", "surrogateescape")).hexdigest()
        return KeystoreEntry(
            key_id=None,
            status="quarantined",
            reason="name-not-allowed",
            name_sha256=digest,
        )
    try:
        if "pem" not in files:
            raise _Quarantine("metadata-without-key")
        pem = _read_regular(files["pem"], MAX_KEYSTORE_FILE_BYTES)
        metadata = None
        if "json" in files:
            try:
                metadata = _metadata(
                    _read_regular(files["json"], MAX_KEYSTORE_FILE_BYTES)
                )
            except _Quarantine:
                metadata = _Metadata(
                    None, None, None, None, None, ("metadata-invalid",)
                )
        return _describe(stem, pem, metadata, include_names=include_names)
    except _Quarantine as quarantine:
        return KeystoreEntry(
            key_id=stem, status="quarantined", reason=quarantine.reason
        )


__all__ = [
    "HPKE_ALGORITHMS",
    "MAX_KEYSTORE_ENTRIES",
    "MAX_KEYSTORE_FILE_BYTES",
    "MAX_KEY_FILE_BYTES",
    "MAX_PBKDF2_ITERATIONS",
    "WEAK_PBKDF2_ITERATIONS",
    "KeystoreEntry",
    "ParsedKey",
    "algorithm_name",
    "fingerprint",
    "key_structure",
    "parse_key",
    "read_keystore",
]
