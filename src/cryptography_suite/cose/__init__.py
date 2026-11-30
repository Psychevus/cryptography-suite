"""COSE-HPKE: HPKE encryption in COSE (draft-ietf-cose-hpke-27).

COSE (RFC 9052) is the CBOR object format of constrained and embedded
systems, WebAuthn, mobile driver's licences (ISO 18013-5), EU digital
identity wallets, SUIT firmware updates, and C2PA content credentials.
COSE-HPKE adds HPKE (RFC 9180) public-key encryption to it. This module
reads and writes those messages with the same pyca/cryptography keys the
SDK's HPKE recipients use, so data can move between a v4 deployment and any
COSE-HPKE implementation:

* **Integrated Encryption** (:func:`encrypt0`, :func:`decrypt0`): one
  recipient, a COSE_Encrypt0 whose ciphertext is HPKE's own, with the
  ``Enc_structure`` as HPKE additional data.
* **Key Encryption** (:func:`encrypt`, :func:`decrypt`): a COSE_Encrypt whose
  content is encrypted once under a random content key, which HPKE wraps to
  each recipient with the ``Recipient_structure`` as HPKE ``info``.
* **Keys** (:func:`encode_key`, :func:`decode_key`): COSE_Key encoding with
  the section 3.4 rules.

All sixteen ciphersuites, HPKE-0 to HPKE-7 in both modes, are implemented in
the base and pre-shared-key modes. The algorithm identifiers and the ``ek``
and ``psk_id`` header labels are the values the draft gives while IANA
assignment is pending, the same values its examples use. Ciphertext is
always attached; a detached payload is rejected as unsupported.

Errors follow the SDK: a malformed message raises
:class:`~cryptography_suite.errors.EnvelopeError`, a message that cannot be
opened with the given key and inputs raises
:class:`~cryptography_suite.errors.AuthenticationError` without saying why,
and invalid arguments raise ``TypeError`` or ``ValueError``.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, TypeAlias, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .._internal.limits import MAX_ONE_SHOT_PLAINTEXT, MAX_RECIPIENTS
from .._internal.secrets import SecretBytes
from ..errors import AuthenticationError, EnvelopeError, ErrorCode
from . import _cbor, _hpke

PublicKey: TypeAlias = _hpke.PublicKey
PrivateKey: TypeAlias = _hpke.PrivateKey

MAX_MESSAGE_BYTES: Final = MAX_ONE_SHOT_PLAINTEXT + 1024 * 1024
"""The largest COSE message accepted for decoding."""

MAX_INPUT_BYTES: Final = _hpke.MAX_INPUT_LENGTH
"""The longest HPKE ``info``, ``recipient_extra_info``, ``kid``, or ``psk_id``."""


class HpkeAlgorithm(IntEnum):
    """COSE-HPKE ciphersuites (draft-ietf-cose-hpke-27 section 4).

    ``HPKE_n`` is Integrated Encryption (COSE_Encrypt0) and ``HPKE_n_KE`` Key
    Encryption (a COSE_Encrypt recipient); an identifier is valid only in its
    own mode.
    """

    HPKE_0 = 35
    """DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM."""
    HPKE_1 = 37
    """DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM."""
    HPKE_2 = 39
    """DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM."""
    HPKE_3 = 41
    """DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM."""
    HPKE_4 = 42
    """DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305."""
    HPKE_5 = 43
    """DHKEM(X448, HKDF-SHA512), HKDF-SHA512, AES-256-GCM."""
    HPKE_6 = 44
    """DHKEM(X448, HKDF-SHA512), HKDF-SHA512, ChaCha20-Poly1305."""
    HPKE_7 = 45
    """DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM."""
    HPKE_0_KE = 46
    HPKE_1_KE = 47
    HPKE_2_KE = 48
    HPKE_3_KE = 49
    HPKE_4_KE = 50
    HPKE_5_KE = 51
    HPKE_6_KE = 52
    HPKE_7_KE = 53

    @property
    def key_encryption(self) -> bool:
        """Whether this is a Key Encryption (``_KE``) identifier."""
        return self >= HpkeAlgorithm.HPKE_0_KE


class ContentAlgorithm(IntEnum):
    """Content encryption algorithms for COSE_Encrypt (RFC 9053)."""

    A128GCM = 1
    A192GCM = 2
    A256GCM = 3
    CHACHA20_POLY1305 = 24


_SUITE_PARTS: Final = (
    (_hpke.P256, _hpke.HKDF_SHA256, _hpke.AES_128_GCM),
    (_hpke.P384, _hpke.HKDF_SHA384, _hpke.AES_256_GCM),
    (_hpke.P521, _hpke.HKDF_SHA512, _hpke.AES_256_GCM),
    (_hpke.X25519, _hpke.HKDF_SHA256, _hpke.AES_128_GCM),
    (_hpke.X25519, _hpke.HKDF_SHA256, _hpke.CHACHA20_POLY1305),
    (_hpke.X448, _hpke.HKDF_SHA512, _hpke.AES_256_GCM),
    (_hpke.X448, _hpke.HKDF_SHA512, _hpke.CHACHA20_POLY1305),
    (_hpke.P256, _hpke.HKDF_SHA256, _hpke.AES_256_GCM),
)
_SUITES: Final = {
    algorithm: _hpke.Suite(*_SUITE_PARTS[index % len(_SUITE_PARTS)])
    for index, algorithm in enumerate(HpkeAlgorithm)
}
_CONTENT_KEY_LENGTHS: Final = {
    ContentAlgorithm.A128GCM: 16,
    ContentAlgorithm.A192GCM: 24,
    ContentAlgorithm.A256GCM: 32,
    ContentAlgorithm.CHACHA20_POLY1305: 32,
}

# Header parameter labels (RFC 9052 section 3.1 and the draft's section 7.3).
_ALG: Final = 1
_CRIT: Final = 2
_CONTENT_TYPE: Final = 3
_KID: Final = 4
_IV: Final = 5
_PARTIAL_IV: Final = 6
_EK: Final = -4
_PSK_ID: Final = -5
_UNDERSTOOD: Final = frozenset({_ALG, _CRIT, _CONTENT_TYPE, _KID, _IV, _EK, _PSK_ID})

_TAG_ENCRYPT0: Final = 16
_TAG_ENCRYPT: Final = 96
_IV_LENGTH: Final = 12
# A protected header is a small map; a budget of its own keeps one message
# from costing 33 full decoding budgets (RFC-0035 COSE-2).
_HEADER_ITEMS: Final = 256
# Full-content decryptions one message may cause: a recipient lifted from
# another message is passed over once, not up to MAX_RECIPIENTS times
# (RFC-0035 COSE-1).
_MAX_CONTENT_ATTEMPTS: Final = 2

# COSE_Key parameters (RFC 9052 section 7, RFC 9053 section 7).
_KTY: Final = 1
_KEY_ID: Final = 2
_KEY_ALG: Final = 3
_KEY_OPS: Final = 4
_CRV: Final = -1
_X: Final = -2
_Y: Final = -3
_D: Final = -4
_KTY_OKP: Final = 1
_KTY_EC2: Final = 2
_DERIVE_BITS: Final = 8
_CURVES: Final = {1: _hpke.P256, 2: _hpke.P384, 3: _hpke.P521}
_OKP_CURVES: Final = {4: _hpke.X25519, 5: _hpke.X448}
_CURVE_IDS: Final = {
    kem.kem_id: curve for curve, kem in (*_CURVES.items(), *_OKP_CURVES.items())
}


def _invalid() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_INVALID)


def _unsupported() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_UNSUPPORTED)


def _bytes(name: str, value: object, limit: int) -> bytes:
    if not isinstance(value, bytes | bytearray | memoryview):
        raise TypeError(f"{name} must be bytes")
    data = bytes(value)
    if len(data) > limit:
        raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
    return data


def _optional_bytes(name: str, value: object, limit: int) -> bytes | None:
    return None if value is None else _bytes(name, value, limit)


def _check_key(key: object, *, private: bool) -> None:
    types = (
        (ec.EllipticCurvePrivateKey, x25519.X25519PrivateKey, x448.X448PrivateKey)
        if private
        else (ec.EllipticCurvePublicKey, x25519.X25519PublicKey, x448.X448PublicKey)
    )
    kind = "private" if private else "public"
    if not isinstance(key, types) or (
        isinstance(key, ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey)
        and not any(kem.owns(key) for kem in _CURVES.values())
    ):
        raise TypeError(
            f"key must be a P-256, P-384, P-521, X25519, or X448 {kind} key"
        )


def _hpke_algorithm(value: int, *, key_encryption: bool) -> HpkeAlgorithm:
    algorithm = HpkeAlgorithm(value)
    if algorithm.key_encryption is not key_encryption:
        mode = "Key Encryption" if key_encryption else "Integrated Encryption"
        raise ValueError(f"{algorithm.name} is not an {mode} algorithm")
    return algorithm


# ----------------------------------------------------------------------
# Messages


@dataclass(frozen=True, slots=True)
class _Headers:
    raw_protected: bytes
    protected: dict[_cbor.Key, object]
    unprotected: dict[_cbor.Key, object]

    def get(self, label: int) -> object:
        return self.protected.get(label, self.unprotected.get(label))


def _headers(raw_protected: object, unprotected: object) -> _Headers:
    if not isinstance(raw_protected, bytes) or not isinstance(unprotected, dict):
        raise _invalid()
    protected = (
        _cbor.decode(raw_protected, max_items=_HEADER_ITEMS) if raw_protected else {}
    )
    if not isinstance(protected, dict):
        raise _invalid()
    if any(type(label) is bytes for label in (*protected, *unprotected)):
        raise _invalid()
    if protected.keys() & unprotected.keys():
        raise _invalid()
    if _CRIT in unprotected or _PSK_ID in unprotected or _EK in protected:
        raise _invalid()
    headers = _Headers(raw_protected, protected, unprotected)
    for label in (_KID, _IV, _PARTIAL_IV, _EK, _PSK_ID):
        if label in protected or label in unprotected:
            if not isinstance(headers.get(label), bytes):
                raise _invalid()
    if protected.get(_PSK_ID) == b"":
        raise _invalid()
    content_type = headers.get(_CONTENT_TYPE)
    if content_type is not None and not (
        type(content_type) is str or (type(content_type) is int and content_type >= 0)
    ):
        raise _invalid()
    return headers


def _check_critical(headers: _Headers) -> None:
    """Fail on a ``crit`` label this layer's processing does not understand."""
    if _CRIT not in headers.protected:
        return
    critical = headers.protected[_CRIT]
    if not isinstance(critical, list) or not critical:
        raise _invalid()
    for label in critical:
        if isinstance(label, bool) or not isinstance(label, int | str):
            raise _invalid()
        if label not in _UNDERSTOOD:
            raise EnvelopeError(ErrorCode.CRITICAL_FIELD_UNSUPPORTED)


def _message(data: object, tag: int, length: int) -> list[object]:
    if not isinstance(data, bytes | bytearray | memoryview):
        raise TypeError("message must be bytes")
    if len(data) > MAX_MESSAGE_BYTES:
        raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
    item = _cbor.decode(bytes(data))
    if isinstance(item, _cbor.Tag):
        if item.number != tag:
            raise _invalid()
        item = item.value
    if not isinstance(item, list) or len(item) != length:
        raise _invalid()
    return item


def _ciphertext(value: object) -> bytes:
    if value is None:
        raise _unsupported()
    if not isinstance(value, bytes):
        raise _invalid()
    return value


def _enc_structure(context: str, raw_protected: bytes, external_aad: bytes) -> bytes:
    return _cbor.encode([context, raw_protected, external_aad])


def _recipient_structure(
    next_layer_algorithm: int, raw_protected: bytes, extra_info: bytes
) -> bytes:
    return _cbor.encode(
        ["HPKE Recipient", next_layer_algorithm, raw_protected, extra_info]
    )


def _pack(message: list[object], tag: int, tagged: bool) -> bytes:
    return _cbor.encode(_cbor.Tag(tag, message) if tagged else message)


def _psk_inputs(psk: bytes | None, psk_id: object) -> tuple[bytes, bytes] | None:
    """The HPKE PSK inputs, or None when the caller's PSK does not fit the mode.

    A layer is in the PSK mode exactly when it carries a (non-empty)
    ``psk_id``; the caller must then hold a non-empty PSK, and otherwise none.
    """
    if psk_id is None:
        return (b"", b"") if psk is None else None
    if not psk:
        return None
    return psk, cast(bytes, psk_id)


def _protected_hpke_header(
    algorithm: HpkeAlgorithm, kid: bytes | None, psk_id: bytes
) -> bytes:
    header: dict[_cbor.Key, object] = {_ALG: int(algorithm)}
    if kid is not None:
        header[_KID] = kid
    if psk_id:
        header[_PSK_ID] = psk_id
    return _cbor.encode(header)


def encrypt0(
    plaintext: bytes,
    public_key: PublicKey,
    *,
    algorithm: HpkeAlgorithm,
    kid: bytes | None = None,
    external_aad: bytes = b"",
    info: bytes = b"",
    psk: bytes | None = None,
    psk_id: bytes | None = None,
    tagged: bool = True,
) -> bytes:
    """Encrypt ``plaintext`` to one recipient as a COSE_Encrypt0 (section 3.2).

    ``algorithm`` must be an Integrated Encryption suite matching the key.
    ``kid`` and ``psk_id`` go in the protected header, so they are
    authenticated. ``info`` is HPKE's info input and ``external_aad`` the
    COSE externally supplied data; both must be given again to decrypt.
    Supplying ``psk`` (at least 32 bytes) and ``psk_id`` selects the PSK mode.
    """
    suite_algorithm = _hpke_algorithm(algorithm, key_encryption=False)
    suite = _SUITES[suite_algorithm]
    _check_key(public_key, private=False)
    if not suite.kem.owns(public_key):
        raise TypeError(f"{suite_algorithm.name} needs a different key type")
    body = _bytes("plaintext", plaintext, MAX_ONE_SHOT_PLAINTEXT)
    aad_input = _bytes("external_aad", external_aad, MAX_ONE_SHOT_PLAINTEXT)
    info_input = _bytes("info", info, MAX_INPUT_BYTES)
    key_id = _optional_bytes("kid", kid, MAX_INPUT_BYTES)
    psk_value, psk_id_value = _hpke.check_psk(
        _optional_bytes("psk", psk, MAX_INPUT_BYTES),
        _optional_bytes("psk_id", psk_id, MAX_INPUT_BYTES),
    )
    protected = _protected_hpke_header(suite_algorithm, key_id, psk_id_value)
    enc, ciphertext = suite.seal(
        public_key,
        body,
        info=info_input,
        aad=_enc_structure("Encrypt0", protected, aad_input),
        psk=psk_value,
        psk_id=psk_id_value,
    )
    return _pack([protected, {_EK: enc}, ciphertext], _TAG_ENCRYPT0, tagged)


def decrypt0(
    message: bytes,
    private_key: PrivateKey,
    *,
    external_aad: bytes = b"",
    info: bytes = b"",
    psk: bytes | None = None,
) -> bytes:
    """Decrypt a COSE_Encrypt0 written with an Integrated Encryption suite.

    The message must name its algorithm in the protected header. ``psk`` is
    required exactly when the message carries a ``psk_id``.
    """
    _check_key(private_key, private=True)
    aad_input = _bytes("external_aad", external_aad, MAX_ONE_SHOT_PLAINTEXT)
    info_input = _bytes("info", info, MAX_INPUT_BYTES)
    psk_value = _optional_bytes("psk", psk, MAX_INPUT_BYTES)
    items = _message(message, _TAG_ENCRYPT0, 3)
    headers = _headers(items[0], items[1])
    _check_critical(headers)
    ciphertext = _ciphertext(items[2])
    if _ALG in headers.unprotected:
        raise _invalid()
    value = headers.protected.get(_ALG)
    if type(value) is not int or value not in _SUITES.keys():
        raise _unsupported()
    algorithm = HpkeAlgorithm(value)
    if algorithm.key_encryption or _EK not in headers.unprotected:
        raise _invalid()
    suite = _SUITES[algorithm]
    inputs = _psk_inputs(psk_value, headers.protected.get(_PSK_ID))
    if inputs is None or not suite.kem.owns(private_key):
        raise AuthenticationError()
    return suite.open(
        private_key,
        cast(bytes, headers.unprotected[_EK]),
        ciphertext,
        info=info_input,
        aad=_enc_structure("Encrypt0", headers.raw_protected, aad_input),
        psk=inputs[0],
        psk_id=inputs[1],
    )


@dataclass(frozen=True, slots=True)
class Recipient:
    """One HPKE Key Encryption recipient of :func:`encrypt`.

    ``algorithm`` must be a ``_KE`` suite matching ``public_key``.
    ``extra_info`` is the Recipient_structure's ``recipient_extra_info``
    (section 3.3.4): bound into the key derivation but never transmitted, so
    the reader must supply the same bytes.
    """

    public_key: PublicKey
    algorithm: HpkeAlgorithm
    kid: bytes | None = None
    extra_info: bytes = b""
    psk: bytes | None = None
    psk_id: bytes | None = None


def encrypt(
    plaintext: bytes,
    recipients: Iterable[Recipient],
    *,
    content_algorithm: ContentAlgorithm = ContentAlgorithm.A256GCM,
    external_aad: bytes = b"",
    tagged: bool = True,
) -> bytes:
    """Encrypt ``plaintext`` once for any number of recipients (section 3.3).

    A fresh content key encrypts the content with ``content_algorithm``; HPKE
    wraps it to each recipient, binding the content algorithm and the
    recipient's protected header through the Recipient_structure.
    """
    layer0 = ContentAlgorithm(content_algorithm)
    body = _bytes("plaintext", plaintext, MAX_ONE_SHOT_PLAINTEXT)
    aad_input = _bytes("external_aad", external_aad, MAX_ONE_SHOT_PLAINTEXT)
    targets = tuple(recipients)
    if not 1 <= len(targets) <= MAX_RECIPIENTS:
        raise ValueError(f"between 1 and {MAX_RECIPIENTS} recipients are required")
    prepared = []
    for target in targets:
        if not isinstance(target, Recipient):
            raise TypeError("recipients must be Recipient instances")
        algorithm = _hpke_algorithm(target.algorithm, key_encryption=True)
        _check_key(target.public_key, private=False)
        if not _SUITES[algorithm].kem.owns(target.public_key):
            raise TypeError(f"{algorithm.name} needs a different key type")
        psk_value, psk_id_value = _hpke.check_psk(
            _optional_bytes("psk", target.psk, MAX_INPUT_BYTES),
            _optional_bytes("psk_id", target.psk_id, MAX_INPUT_BYTES),
        )
        protected = _protected_hpke_header(
            algorithm,
            _optional_bytes("kid", target.kid, MAX_INPUT_BYTES),
            psk_id_value,
        )
        extra_info = _bytes("extra_info", target.extra_info, MAX_INPUT_BYTES)
        prepared.append(
            (target, algorithm, protected, extra_info, psk_value, psk_id_value)
        )
    protected0 = _cbor.encode({_ALG: int(layer0)})
    iv = secrets.token_bytes(_IV_LENGTH)
    entries: list[object] = []
    key_length = _CONTENT_KEY_LENGTHS[layer0]
    with SecretBytes.adopt(bytearray(secrets.token_bytes(key_length))) as cek:
        view = cek.readonly_view()
        try:
            cipher = (
                ChaCha20Poly1305(view)
                if layer0 is ContentAlgorithm.CHACHA20_POLY1305
                else AESGCM(view)
            )
            ciphertext = cipher.encrypt(
                iv, body, _enc_structure("Encrypt", protected0, aad_input)
            )
            for (
                target,
                algorithm,
                protected,
                extra,
                psk_value,
                psk_id_value,
            ) in prepared:
                enc, wrapped = _SUITES[algorithm].seal(
                    target.public_key,
                    view,
                    info=_recipient_structure(int(layer0), protected, extra),
                    aad=b"",
                    psk=psk_value,
                    psk_id=psk_id_value,
                )
                entries.append([protected, {_EK: enc}, wrapped])
        finally:
            view.release()
    return _pack([protected0, {_IV: iv}, ciphertext, entries], _TAG_ENCRYPT, tagged)


def _content_algorithm(headers: _Headers) -> ContentAlgorithm:
    value = headers.get(_ALG)
    if type(value) is not int or value not in _CONTENT_KEY_LENGTHS.keys():
        raise _unsupported()
    return ContentAlgorithm(value)


def decrypt(
    message: bytes,
    private_key: PrivateKey,
    *,
    kid: bytes | None = None,
    extra_info: bytes = b"",
    external_aad: bytes = b"",
    psk: bytes | None = None,
) -> bytes:
    """Decrypt a COSE_Encrypt with an HPKE Key Encryption recipient.

    Each HPKE recipient whose suite matches the key (and, when ``kid`` is
    given, whose key identifier equals it) is tried in order; recipients of
    other content key distribution methods are skipped. ``psk`` selects the
    recipients written in the PSK mode.
    """
    _check_key(private_key, private=True)
    key_id = _optional_bytes("kid", kid, MAX_INPUT_BYTES)
    info_input = _bytes("extra_info", extra_info, MAX_INPUT_BYTES)
    aad_input = _bytes("external_aad", external_aad, MAX_ONE_SHOT_PLAINTEXT)
    psk_value = _optional_bytes("psk", psk, MAX_INPUT_BYTES)
    items = _message(message, _TAG_ENCRYPT, 4)
    headers = _headers(items[0], items[1])
    _check_critical(headers)
    if _PARTIAL_IV in headers.protected or _PARTIAL_IV in headers.unprotected:
        raise _unsupported()
    layer0 = _content_algorithm(headers)
    iv = headers.get(_IV)
    if not isinstance(iv, bytes) or len(iv) != _IV_LENGTH:
        raise _invalid()
    ciphertext = _ciphertext(items[2])
    entries = items[3]
    if not isinstance(entries, list) or not entries:
        raise _invalid()
    if len(entries) > MAX_RECIPIENTS:
        raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
    content_aad = _enc_structure("Encrypt", headers.raw_protected, aad_input)
    candidates = []
    for entry in entries:
        if not isinstance(entry, list) or len(entry) not in (3, 4):
            raise _invalid()
        recipient = _headers(entry[0], entry[1])
        value = recipient.get(_ALG)
        if type(value) is not int or value not in _SUITES.keys():
            continue
        algorithm = HpkeAlgorithm(value)
        if (
            not algorithm.key_encryption
            or _ALG in recipient.unprotected
            or len(entry) != 3
            or _EK not in recipient.unprotected
        ):
            raise _invalid()
        _check_critical(recipient)
        candidates.append((recipient, algorithm, _ciphertext(entry[2])))
    attempts = 0
    for recipient, algorithm, wrapped in candidates:
        suite = _SUITES[algorithm]
        inputs = _psk_inputs(psk_value, recipient.protected.get(_PSK_ID))
        if (
            inputs is None
            or not suite.kem.owns(private_key)
            or (key_id is not None and recipient.get(_KID) != key_id)
        ):
            continue
        try:
            cek = suite.open(
                private_key,
                cast(bytes, recipient.unprotected[_EK]),
                wrapped,
                info=_recipient_structure(
                    int(layer0), recipient.raw_protected, info_input
                ),
                aad=b"",
                psk=inputs[0],
                psk_id=inputs[1],
            )
        except AuthenticationError:
            continue
        if len(cek) != _CONTENT_KEY_LENGTHS[layer0]:
            continue
        if attempts == _MAX_CONTENT_ATTEMPTS:
            break
        attempts += 1
        with SecretBytes(cek) as content_key:
            view = content_key.readonly_view()
            try:
                cipher = (
                    ChaCha20Poly1305(view)
                    if layer0 is ContentAlgorithm.CHACHA20_POLY1305
                    else AESGCM(view)
                )
                return cipher.decrypt(iv, ciphertext, content_aad)
            except InvalidTag:
                # A recipient lifted from another message opens to that
                # message's key; another recipient may still match.
                continue
            finally:
                view.release()
    raise AuthenticationError()


# ----------------------------------------------------------------------
# Keys


@dataclass(frozen=True, slots=True)
class CoseKey:
    """A decoded COSE_Key: the key, and its ``alg`` and ``kid`` if present."""

    key: PublicKey | PrivateKey
    algorithm: HpkeAlgorithm | None
    kid: bytes | None


def _kem_of(key: PublicKey | PrivateKey) -> _hpke.Kem:
    return next(
        kem
        for kem in (_hpke.P256, _hpke.P384, _hpke.P521, _hpke.X25519, _hpke.X448)
        if kem.owns(key)
    )


def _field_bytes(kem: _hpke.Kem) -> int:
    return (kem.public_length - 1) // 2


def encode_key(
    key: PublicKey | PrivateKey,
    *,
    algorithm: HpkeAlgorithm | None = None,
    kid: bytes | None = None,
) -> bytes:
    """Encode ``key`` as a COSE_Key (section 3.4 and figure 1).

    A private key is encoded with its public coordinates and
    ``key_ops: [derive bits]``; pass ``key.public_key()`` to share it.
    ``algorithm``, when given, must match the key and restricts its use to
    that suite.
    """
    public: PublicKey
    if isinstance(
        key, ec.EllipticCurvePrivateKey | x25519.X25519PrivateKey | x448.X448PrivateKey
    ):
        private, public = True, key.public_key()
    else:
        private, public = False, key
    _check_key(key, private=private)
    kem = _kem_of(key)
    if algorithm is not None and not _SUITES[HpkeAlgorithm(algorithm)].kem.owns(key):
        raise TypeError(f"{HpkeAlgorithm(algorithm).name} needs a different key type")
    encoded = _hpke.serialize_public_key(public)
    fields: dict[_cbor.Key, object] = {_CRV: _CURVE_IDS[kem.kem_id]}
    if kem.curve is not None:
        size = _field_bytes(kem)
        fields.update(
            {_KTY: _KTY_EC2, _X: encoded[1 : 1 + size], _Y: encoded[1 + size :]}
        )
        if private:
            scalar = (
                cast(ec.EllipticCurvePrivateKey, key).private_numbers().private_value
            )
            fields[_D] = scalar.to_bytes(size, "big")
    else:
        fields.update({_KTY: _KTY_OKP, _X: encoded})
        if private:
            fields[_D] = cast(
                x25519.X25519PrivateKey | x448.X448PrivateKey, key
            ).private_bytes_raw()
    if private:
        fields[_KEY_OPS] = [_DERIVE_BITS]
    if algorithm is not None:
        fields[_KEY_ALG] = int(algorithm)
    if kid is not None:
        fields[_KEY_ID] = _bytes("kid", kid, MAX_INPUT_BYTES)
    return _cbor.encode(fields)


def _key_field(
    fields: dict[_cbor.Key, object], label: int, length: int
) -> bytes | None:
    if label not in fields:
        return None
    value = fields[label]
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError("not a usable COSE key")
    return value


def _decode_ec2(
    fields: dict[_cbor.Key, object], kem: _hpke.Kem
) -> PublicKey | PrivateKey:
    size = _field_bytes(kem)
    x, y, d = (_key_field(fields, label, size) for label in (_X, _Y, _D))
    curve = cast(ec.EllipticCurve, kem.curve)
    public: ec.EllipticCurvePublicKey | None = None
    if x is not None and y is not None:
        public = ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x04" + x + y)
    elif x is not None or y is not None:
        raise ValueError("not a usable COSE key")
    if d is None:
        if public is None:
            raise ValueError("not a usable COSE key")
        return public
    private = ec.derive_private_key(int.from_bytes(d, "big"), curve)
    if public is not None and private.public_key() != public:
        raise ValueError("the COSE key's private and public parts differ")
    return private


def _decode_okp(
    fields: dict[_cbor.Key, object], kem: _hpke.Kem
) -> PublicKey | PrivateKey:
    x = _key_field(fields, _X, kem.public_length)
    d = _key_field(fields, _D, kem.public_length)
    montgomery = cast(
        type[x25519.X25519PrivateKey] | type[x448.X448PrivateKey], kem.montgomery
    )
    if d is None:
        if x is None:
            raise ValueError("not a usable COSE key")
        return _hpke.deserialize_public_key(kem, x)
    private = montgomery.from_private_bytes(d)
    if x is not None and private.public_key().public_bytes_raw() != x:
        raise ValueError("the COSE key's private and public parts differ")
    return private


def decode_key(data: bytes) -> CoseKey:
    """Decode a COSE_Key for a COSE-HPKE suite and check it (section 3.4).

    EC2 keys on P-256, P-384, or P-521 and OKP keys on X25519 or X448 are
    accepted. Any ``alg`` must be a COSE-HPKE suite for the key's curve; any
    ``key_ops`` must be exactly ``[derive bits]`` on a private key and empty
    on a public key; and the public parts of a private key must match it.
    Raises ``ValueError`` for anything else.
    """
    if not isinstance(data, bytes | bytearray | memoryview):
        raise TypeError("COSE key must be bytes")
    try:
        fields = _cbor.decode(bytes(data))
    except EnvelopeError:
        raise ValueError("not a usable COSE key") from None
    if not isinstance(fields, dict):
        raise ValueError("not a usable COSE key")
    kty, curve_id = fields.get(_KTY), fields.get(_CRV)
    if type(kty) is not int or type(curve_id) is not int:
        raise ValueError("unsupported COSE key type or curve")
    if kty == _KTY_EC2 and curve_id in _CURVES:
        key = _decode_ec2(fields, _CURVES[curve_id])
    elif kty == _KTY_OKP and curve_id in _OKP_CURVES:
        key = _decode_okp(fields, _OKP_CURVES[curve_id])
    else:
        raise ValueError("unsupported COSE key type or curve")
    private = not isinstance(
        key, ec.EllipticCurvePublicKey | x25519.X25519PublicKey | x448.X448PublicKey
    )
    if _KEY_OPS in fields:
        operations = fields[_KEY_OPS]
        if (
            not isinstance(operations, list)
            or any(type(operation) is not int for operation in operations)
            or operations != ([_DERIVE_BITS] if private else [])
        ):
            raise ValueError("COSE-HPKE keys allow only derive-bits key_ops")
    algorithm: HpkeAlgorithm | None = None
    if _KEY_ALG in fields:
        value = fields[_KEY_ALG]
        if type(value) is not int or value not in _SUITES.keys():
            raise ValueError("the COSE key's algorithm is not a COSE-HPKE suite")
        algorithm = HpkeAlgorithm(value)
        if not _SUITES[algorithm].kem.owns(key):
            raise ValueError("the COSE key's algorithm does not match its curve")
    kid = fields.get(_KEY_ID)
    if kid is not None and not isinstance(kid, bytes):
        raise ValueError("not a usable COSE key")
    return CoseKey(key=key, algorithm=algorithm, kid=kid)


__all__ = [
    "MAX_INPUT_BYTES",
    "MAX_MESSAGE_BYTES",
    "ContentAlgorithm",
    "CoseKey",
    "HpkeAlgorithm",
    "PrivateKey",
    "PublicKey",
    "Recipient",
    "decode_key",
    "decrypt",
    "decrypt0",
    "encode_key",
    "encrypt",
    "encrypt0",
]
