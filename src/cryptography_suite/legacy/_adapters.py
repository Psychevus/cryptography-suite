"""Readers for the v3 encrypted-file formats (RFC-0008).

Every v3 format is one AES-256-GCM stream under a key derived from a
password, with the 16-byte tag at the very end:

* ``raw-aes``: ``salt (16) || nonce (12) || ciphertext || tag``, as
  ``encrypt_file`` of the 3.0.0 release wrote it. The key derivation is not
  recorded, so the caller declares it.
* ``password-aes-v3``: the same bytes, Base64-encoded, as ``aes_encrypt``
  of 3.0.0 returned them; at most 64 MiB.
* ``csf-v2``: a 12-byte header (``CSF!``, version 2, KDF id, salt and nonce
  lengths, chunk size), then salt, nonce, ciphertext, and tag; the header is
  authenticated as GCM additional data. Written only by the unreleased 3.x
  line.
* ``csf-v1``: the same layout with version 1, whose header is *not*
  authenticated.

A reader parses only the format it is told, never another one after a
failure, and decides nothing from the input that the caller did not
declare: a CSF file of the other version, an unknown KDF identifier, or an
unexpected field length is refused. Plaintext returned by ``read`` is not
authenticated until ``read`` has returned ``b""`` without raising, because
GCM verifies its tag only at the end; it must go only to a transactional
sink that is committed after that.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
from dataclasses import dataclass
from typing import BinaryIO, Final

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..errors import AuthenticationError, EnvelopeError, ErrorCode
from .formats import LegacyFormat

#: Largest plaintext a streaming legacy adapter emits (RFC-0008).
MAX_STREAM_PLAINTEXT: Final = 16 * 1024**3
#: Largest plaintext of a ``password-aes-v3`` value (RFC-0008).
MAX_ONE_SHOT_PLAINTEXT: Final = 64 * 1024**2
#: Formats that have an adapter; the others are refused.
SUPPORTED_FORMATS: Final = frozenset(
    {
        LegacyFormat.CSF_V2,
        LegacyFormat.CSF_V1,
        LegacyFormat.RAW_AES,
        LegacyFormat.PORTABLE_AES_V3,
    }
)

_SALT: Final = 16
_NONCE: Final = 12
_TAG: Final = 16
_KEY: Final = 32
_CSF_MAGIC: Final = b"CSF!"
_CSF_FIXED: Final = 12
_CSF_CHUNK: Final = 64 * 1024
_CSF_KDFS: Final = {1: "scrypt", 2: "pbkdf2", 3: "argon2"}
_READ: Final = 64 * 1024
_MAX_PASSWORD: Final = 16 * 1024


def _bounded(value: object, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer from {low} through {high}")
    return value


@dataclass(frozen=True)
class LegacyKdf:
    """The password-based key derivation a v3 file was written with.

    The defaults are v3's. v3 read the Argon2 parameters from
    ``CRYPTOSUITE_ARGON2_*`` environment variables and never recorded them,
    so a deployment that changed them must declare its values here.
    """

    algorithm: str
    scrypt_n: int = 2**14
    scrypt_r: int = 8
    scrypt_p: int = 1
    pbkdf2_iterations: int = 100_000
    argon2_memory_kib: int = 65_536
    argon2_iterations: int = 3
    argon2_lanes: int = 1

    def __post_init__(self) -> None:
        if self.algorithm not in ("scrypt", "pbkdf2", "argon2"):
            raise ValueError("algorithm must be scrypt, pbkdf2, or argon2")
        _bounded(self.scrypt_n, "scrypt_n", 2, 2**20)
        if self.scrypt_n & (self.scrypt_n - 1):
            raise ValueError("scrypt_n must be a power of two")
        _bounded(self.scrypt_r, "scrypt_r", 1, 32)
        _bounded(self.scrypt_p, "scrypt_p", 1, 16)
        _bounded(self.pbkdf2_iterations, "pbkdf2_iterations", 1, 10_000_000)
        _bounded(self.argon2_lanes, "argon2_lanes", 1, 64)
        _bounded(
            self.argon2_memory_kib,
            "argon2_memory_kib",
            8 * self.argon2_lanes,
            4 * 1024**2,
        )
        _bounded(self.argon2_iterations, "argon2_iterations", 1, 64)

    def derive(self, password: bytes, salt: bytes) -> bytearray:
        """Derive the 32-byte AES key, exactly as v3 did."""
        if self.algorithm == "scrypt":
            return bytearray(
                Scrypt(
                    salt=salt,
                    length=_KEY,
                    n=self.scrypt_n,
                    r=self.scrypt_r,
                    p=self.scrypt_p,
                ).derive(password)
            )
        if self.algorithm == "pbkdf2":
            return bytearray(
                PBKDF2HMAC(
                    algorithm=hashes.SHA256(),
                    length=_KEY,
                    salt=salt,
                    iterations=self.pbkdf2_iterations,
                ).derive(password)
            )
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

            derived = Argon2id(
                salt=salt,
                length=_KEY,
                iterations=self.argon2_iterations,
                lanes=self.argon2_lanes,
                memory_cost=self.argon2_memory_kib,
            ).derive(password)
        except (ImportError, UnsupportedAlgorithm):
            raise EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED) from None
        return bytearray(derived)


class LegacyReader:
    """A readable stream of a legacy file's plaintext, authenticated at EOF.

    After ``read`` returns ``b""``, the GCM tag has verified and
    ``source_sha256``, ``source_bytes``, and ``plaintext_bytes`` describe the
    input. Until then the plaintext is unauthenticated.
    """

    def __init__(
        self,
        source: BinaryIO,
        *,
        legacy_format: LegacyFormat,
        password: bytes,
        kdf: LegacyKdf | None,
        max_plaintext_bytes: int,
    ) -> None:
        self._source: BinaryIO | _Decoded = source
        self._digest = hashlib.sha256()
        self._source_bytes = 0
        self._plaintext_bytes = 0
        self._limit = max_plaintext_bytes
        self._held = b""
        self._buffer = bytearray()
        self._done = False
        self.legacy_format = legacy_format
        warnings: list[str] = []
        if legacy_format is LegacyFormat.PORTABLE_AES_V3:
            self._source = _Decoded(self._read_base64())
        aad, salt, nonce, declared = self._header()
        if kdf is None:
            if declared is None:
                raise ValueError(
                    f"{legacy_format.value} does not record its key derivation: "
                    "declare it with kdf=LegacyKdf(...)"
                )
            kdf = LegacyKdf(declared)
        elif declared is not None and kdf.algorithm != declared:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        if declared is None:
            warnings.append(
                "the key derivation was declared by the caller; the file does not "
                "record it"
            )
        if kdf.algorithm == "argon2":
            warnings.append(
                "v3 files do not record Argon2 parameters; the ones used were "
                "declared or are v3's defaults"
            )
        if legacy_format is LegacyFormat.CSF_V1:
            warnings.append("csf-v1 headers are not authenticated")
        self.kdf = kdf
        self.warnings = tuple(warnings)
        key = kdf.derive(password, salt)
        try:
            self._decryptor = Cipher(
                algorithms.AES(bytes(key)), modes.GCM(nonce)
            ).decryptor()
        finally:
            key[:] = bytes(len(key))
        if aad is not None:
            self._decryptor.authenticate_additional_data(aad)

    # -- parsing ---------------------------------------------------------

    def _take(self, count: int) -> bytes:
        # A bytearray grows in place: short reads from a pipe or socket cost
        # linear time, not quadratic (RFC-0035 MIG-7).
        data = bytearray()
        while len(data) < count:
            piece = self._source.read(count - len(data))
            if not piece:
                break
            data += piece
        self._digest.update(data)
        self._source_bytes += len(data)
        return bytes(data)

    def _read_base64(self) -> bytes:
        limit = 4 * math.ceil((_SALT + _NONCE + MAX_ONE_SHOT_PLAINTEXT + _TAG) / 3) + 2
        text = self._take(limit + 1)
        if len(text) > limit:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        text = text.removesuffix(b"\n").removesuffix(b"\r")
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise EnvelopeError(ErrorCode.FORMAT_INVALID) from None

    def _header(self) -> tuple[bytes | None, bytes, bytes, str | None]:
        if self.legacy_format in (LegacyFormat.RAW_AES, LegacyFormat.PORTABLE_AES_V3):
            prefix = self._raw_take(_SALT + _NONCE)
            if len(prefix) != _SALT + _NONCE:
                raise EnvelopeError(ErrorCode.FORMAT_INVALID)
            return None, prefix[:_SALT], prefix[_SALT:], None
        fixed = self._raw_take(_CSF_FIXED)
        if len(fixed) != _CSF_FIXED or fixed[:4] != _CSF_MAGIC:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        version, kdf_id, salt_length, nonce_length = fixed[4:8]
        if version not in (1, 2):
            raise EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)
        expected = 2 if self.legacy_format is LegacyFormat.CSF_V2 else 1
        if (
            version != expected
            or kdf_id not in _CSF_KDFS
            or salt_length != _SALT
            or nonce_length != _NONCE
            or int.from_bytes(fixed[8:12], "big") != _CSF_CHUNK
        ):
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        rest = self._raw_take(_SALT + _NONCE)
        if len(rest) != _SALT + _NONCE:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        aad = fixed + rest if version == 2 else None
        return aad, rest[:_SALT], rest[_SALT:], _CSF_KDFS[kdf_id]

    def _raw_take(self, count: int) -> bytes:
        if isinstance(self._source, _Decoded):
            return self._source.read(count)
        return self._take(count)

    # -- streaming -------------------------------------------------------

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        """Return up to ``size`` plaintext bytes (all of them for ``-1``)."""
        while not self._done and (size < 0 or len(self._buffer) < size):
            self._fill()
        if size < 0:
            size = len(self._buffer)
        piece = bytes(self._buffer[:size])
        del self._buffer[:size]
        return piece

    def _fill(self) -> None:
        if isinstance(self._source, _Decoded):
            chunk = self._source.read(_READ)
        else:
            chunk = self._take(_READ)
        data = self._held + chunk
        if chunk:
            body, self._held = data[:-_TAG], data[-_TAG:]
            self._emit(self._decryptor.update(body))
            return
        if len(data) != _TAG:
            raise EnvelopeError(ErrorCode.FORMAT_INVALID)
        try:
            self._emit(self._decryptor.finalize_with_tag(data))
        except InvalidTag:
            raise AuthenticationError() from None
        self._done = True

    def _emit(self, plaintext: bytes) -> None:
        self._plaintext_bytes += len(plaintext)
        if self._plaintext_bytes > self._limit:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        self._buffer += plaintext

    @property
    def finished(self) -> bool:
        """Whether the input ended and its tag verified."""
        return self._done and not self._buffer

    @property
    def source_sha256(self) -> str:
        return self._digest.hexdigest()

    @property
    def source_bytes(self) -> int:
        return self._source_bytes

    @property
    def plaintext_bytes(self) -> int:
        return self._plaintext_bytes


class _Decoded:
    """The decoded bytes of a ``password-aes-v3`` value, as a stream."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    def read(self, size: int) -> bytes:
        piece = self._data[self._offset : self._offset + size]
        self._offset += len(piece)
        return piece


def open_legacy(
    source: BinaryIO,
    *,
    legacy_format: LegacyFormat | str,
    password: bytes,
    kdf: LegacyKdf | None = None,
    max_plaintext_bytes: int = MAX_STREAM_PLAINTEXT,
) -> LegacyReader:
    """Open a v3 file of the named format for reading its plaintext.

    Args:
        source: The legacy file, read once from its current position.
        legacy_format: The format the caller declares. Nothing is detected.
        password: The password, as the UTF-8 bytes v3 derived its key from.
        kdf: The key derivation. CSF files record the algorithm, and the
            argument may only add parameters to it; ``raw-aes`` and
            ``password-aes-v3`` require it.
        max_plaintext_bytes: Refuse longer plaintext with ``LIMIT_EXCEEDED``.

    Raises:
        AuthenticationError: The password is wrong, or the file was changed;
            raised by ``read`` at the end of the input.
        EnvelopeError: The file is malformed (``FORMAT_INVALID``), of an
            unknown CSF version or a format without an adapter
            (``FORMAT_UNSUPPORTED``), or too large (``LIMIT_EXCEEDED``).
    """
    try:
        declared = LegacyFormat(legacy_format)
    except ValueError:
        raise ValueError("unknown legacy format") from None
    if declared not in SUPPORTED_FORMATS:
        raise EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)
    if (
        not isinstance(password, bytes | bytearray)
        or not 1 <= len(password) <= _MAX_PASSWORD
    ):
        raise ValueError("password must be 1 to 16384 bytes")
    if kdf is not None and not isinstance(kdf, LegacyKdf):
        raise TypeError("kdf must be a LegacyKdf")
    if not callable(getattr(source, "read", None)):
        raise TypeError("source must be a readable binary stream")
    limit = _bounded(
        max_plaintext_bytes, "max_plaintext_bytes", 0, MAX_STREAM_PLAINTEXT
    )
    if declared is LegacyFormat.PORTABLE_AES_V3:
        limit = min(limit, MAX_ONE_SHOT_PLAINTEXT)
    return LegacyReader(
        source,
        legacy_format=declared,
        password=bytes(password),
        kdf=kdf,
        max_plaintext_bytes=limit,
    )


__all__ = [
    "MAX_ONE_SHOT_PLAINTEXT",
    "MAX_STREAM_PLAINTEXT",
    "SUPPORTED_FORMATS",
    "LegacyKdf",
    "LegacyReader",
    "open_legacy",
]
