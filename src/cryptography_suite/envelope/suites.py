"""Suite 1: AES-256-GCM with an HKDF-SHA-512 key schedule and commitments.

See ``docs/v4/spec/envelope-format.md`` section "Suite 1" for the normative
definition. Every envelope has a fresh 256-bit data-encryption key (DEK) and a
fresh 256-bit message identifier. HKDF-SHA-512 expands them into four
independent 256-bit values:

* the AES-256-GCM content key;
* a key commitment stored in the protected header, which binds the envelope
  to exactly one DEK so no two recipients can decrypt it differently;
* the context-binding key for the opaque keyed context commitment; and
* the recipient-manifest key that authenticates the mutable recipient
  section, so rewrap can replace recipients without touching ciphertext.

Because the content key is unique per envelope, record nonces are the
deterministic record index, and the AAD binds the protected-header digest,
the index, and the final-record flag (the STREAM construction).
"""

from __future__ import annotations

import hmac
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as crypto_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .._internal.secrets import wipe

SUITE_1_ID: Final = 1
SUITE_1_NAME: Final = "CS4-AES256GCM-HKDF-SHA512-COMMIT"
DEK_LENGTH: Final = 32
MESSAGE_ID_LENGTH: Final = 32
COMMITMENT_LENGTH: Final = 32
TAG_LENGTH: Final = 16
NONCE_LENGTH: Final = 12

KEY_SCHEDULE_INFO: Final = b"cryptography-suite/v4 suite-1 key-schedule"
CONTEXT_LABEL: Final = b"cryptography-suite/v4 context\x00"
RECIPIENTS_LABEL: Final = b"cryptography-suite/v4 recipients\x00"
RECORD_LABEL: Final = b"cryptography-suite/v4 record\x00"

_SCHEDULE_LENGTH: Final = 4 * 32
_ENCRYPTION_KEY: Final = slice(0, 32)
_KEY_COMMITMENT: Final = slice(32, 64)
_CONTEXT_KEY: Final = slice(64, 96)
_RECIPIENTS_KEY: Final = slice(96, 128)


class RecordAuthenticationError(Exception):
    """A record, commitment, or manifest failed authentication."""


def record_nonce(index: int) -> bytes:
    return b"\x00\x00\x00\x00" + index.to_bytes(8, "big")


def record_aad(header_digest: bytes, index: int, final: bool) -> bytes:
    return RECORD_LABEL + header_digest + index.to_bytes(8, "big") + bytes((final,))


class SuiteKeys:
    """Derived per-envelope key material, wiped on :meth:`close`."""

    __slots__ = ("_aead", "_material")

    def __init__(self, dek: memoryview | bytes | bytearray, message_id: bytes) -> None:
        if len(dek) != DEK_LENGTH:
            raise RecordAuthenticationError("data key has the wrong length")
        if len(message_id) != MESSAGE_ID_LENGTH:
            raise ValueError("message identifier has the wrong length")
        material = bytearray(_SCHEDULE_LENGTH)
        kdf = HKDF(
            algorithm=hashes.SHA512(),
            length=_SCHEDULE_LENGTH,
            salt=bytes(message_id),
            info=KEY_SCHEDULE_INFO,
        )
        if hasattr(kdf, "derive_into"):
            # Derive straight into the buffer the SDK owns and wipes.
            kdf.derive_into(dek, material)
        else:  # pragma: no cover - cryptography releases before derive_into
            material[:] = kdf.derive(bytes(dek))
        self._material = material
        self._aead: AESGCM | None = AESGCM(memoryview(material)[_ENCRYPTION_KEY])

    def _view(self, part: slice) -> memoryview:
        if self._aead is None:
            raise ValueError("suite keys are closed")
        return memoryview(self._material)[part]

    def _mac(self, part: slice, message: bytes) -> bytes:
        mac = crypto_hmac.HMAC(self._view(part), hashes.SHA256())
        mac.update(message)
        return mac.finalize()

    @property
    def key_commitment(self) -> bytes:
        return bytes(self._view(_KEY_COMMITMENT))

    def verify_key_commitment(self, stored: bytes) -> None:
        if not hmac.compare_digest(self.key_commitment, stored):
            raise RecordAuthenticationError("key commitment mismatch")

    def context_commitment(self, canonical_context: bytes) -> bytes:
        return self._mac(_CONTEXT_KEY, CONTEXT_LABEL + canonical_context)

    def context_matches(self, canonical_context: bytes, stored: bytes) -> bool:
        return hmac.compare_digest(self.context_commitment(canonical_context), stored)

    def recipients_mac(self, header_digest: bytes, recipients_cbor: bytes) -> bytes:
        return self._mac(
            _RECIPIENTS_KEY,
            RECIPIENTS_LABEL + header_digest + recipients_cbor,
        )

    def verify_recipients_mac(
        self,
        header_digest: bytes,
        recipients_cbor: bytes,
        stored: bytes,
    ) -> None:
        expected = self.recipients_mac(header_digest, recipients_cbor)
        if not hmac.compare_digest(expected, stored):
            raise RecordAuthenticationError("recipient manifest mismatch")

    def seal_record(
        self,
        header_digest: bytes,
        index: int,
        final: bool,
        plaintext: bytes | memoryview,
    ) -> bytes:
        if self._aead is None:
            raise ValueError("suite keys are closed")
        return self._aead.encrypt(
            record_nonce(index),
            plaintext,
            record_aad(header_digest, index, final),
        )

    def open_record(
        self,
        header_digest: bytes,
        index: int,
        final: bool,
        ciphertext: bytes | memoryview,
    ) -> bytes:
        if self._aead is None:
            raise ValueError("suite keys are closed")
        try:
            return self._aead.decrypt(
                record_nonce(index),
                ciphertext,
                record_aad(header_digest, index, final),
            )
        except InvalidTag:
            raise RecordAuthenticationError("record authentication failed") from None

    def close(self) -> None:
        self._aead = None
        wipe(self._material)

    def __enter__(self) -> SuiteKeys:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return "SuiteKeys(<redacted>)"


__all__: list[str] = []
