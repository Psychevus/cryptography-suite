"""Quorum recipients: k-of-n split knowledge and dual control (RFC-0021).

A quorum recipient protects the data key so that no single custodian can
recover it, the "split knowledge and dual control" that key-management
standards such as PCI DSS require for recovery keys. The data key is split
with Shamir secret sharing over GF(2^8) into ``n`` shares; any ``threshold``
of them reconstruct it, and fewer reveal nothing about it. Each share is
wrapped with HPKE (RFC-0012) to one custodian's public key, classical or
post-quantum hybrid (RFC-0017), and bound to the envelope header, the quorum
version, and its own share index, so shares cannot be moved between
envelopes, quorums, or positions. A tag keyed from the data key covers the
whole wrapped structure, so after recovery every share, including the ones
recovery did not need, is authenticated, and a wrong reconstruction is
detected.

Sealing needs only the custodians' public keys. Recovery works either way:

* in one process, by registering at least ``threshold`` custodian private
  keys with :meth:`QuorumRecipientProvider.add_custodian_identity`; or
* as a distributed ceremony (RFC-0025), where no private key ever leaves its
  custodian: a :class:`RecoveryCeremony` attached to the provider turns the
  first open attempt into one :class:`ShareRequest` per custodian, each
  custodian runs :func:`release_share` on their own machine, which decrypts
  only their share and re-encrypts it to the ceremony's ephemeral key, and
  the coordinator's next open succeeds once ``threshold`` releases arrived.

Requests travel over channels nobody has to trust (RFC-0035). A custodian
releases only to the coordinator whose :attr:`RecoveryCeremony.fingerprint`
they received out of band, so a request that names another key, altered or
forged, is refused. Each request also carries a one-time token encrypted to
its custodian, and a release must carry a MAC under that token, so only the
custodian can answer it: a release from anyone else is refused before it is
decrypted, it never replaces an earlier one, and it cannot be blamed on a
custodian who did not send it.

A released share is only as honest as its custodian. Recovery therefore
searches the released shares for a combination that the integrity tag
accepts, so one dishonest release cannot block recovery once enough honest
ones are in, and every other release is checked against the recovered
polynomial; an inconsistent one is discarded and its request listed in
:attr:`RecoveryCeremony.rejected` (RFC-0031).
A quorum version names its threshold and custodian set; changing either is a
new version under the same ``key_id``, and ``rewrap`` moves envelopes to it.

The GF(2^8) arithmetic uses table lookups; it runs only when sealing and in
recovery, on secret-independent share coordinates, and is not intended for
use where an attacker can time those operations at fine grain.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import itertools
import json
import re
import secrets
import struct
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, cast

from .._internal.secrets import SecretBytes
from .._internal.validation import validate_provider_id
from ..errors import AuthenticationError, ErrorCode, ProviderError
from .base import ReadOnlySecret, SecretBuffer
from .hpke import (
    _SPECS,
    HpkeKem,
    HpkeRecipientProvider,
    PrivateKey,
    PublicKey,
    _private_kem,
    _public_kem,
    generate_private_key,
    key_version,
    load_public_key_text,
    post_quantum_available,
    public_key_text,
)
from .models import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

DEFAULT_PROVIDER_ID: Final = "cryptography-suite.quorum"
WRAPPING_ALGORITHM: Final = "cs4-quorum-shamir-gf256-hpke"
MAX_CUSTODIANS: Final = 16

_FORMAT_VERSION: Final = 1
_SHARE_PROVIDER_ID: Final = "cryptography-suite.quorum-share"
_VERSION_LABEL: Final = b"cryptography-suite/v4 quorum key\x00"
_SHARE_LABEL: Final = b"cryptography-suite/v4 quorum share\x00"
_INTEGRITY_LABEL: Final = b"cryptography-suite/v4 quorum integrity\x00"
_RELEASE_PROVIDER_ID: Final = "cryptography-suite.quorum-release"
_RELEASE_LABEL: Final = b"cryptography-suite/v4 quorum share release\x00"
_TOKEN_LABEL: Final = b"cryptography-suite/v4 quorum release token\x00"
_RESPONSE_LABEL: Final = b"cryptography-suite/v4 quorum release mac\x00"
_TOKEN_LENGTH: Final = 32
REQUEST_SCHEMA: Final = "cs-quorum-share-request/2"
RESPONSE_SCHEMA: Final = "cs-quorum-share-response/2"
_MAX_MESSAGE_BYTES: Final = 64 * 1024
_HEX_ID: Final = re.compile(r"[0-9a-f]{32}")
_HEX_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_HPKE_ALGORITHMS: Final = frozenset(spec.algorithm for spec in _SPECS.values())
_LOCAL: Final = ProviderRequest(deadline=None, cancel=None, operation_id="op_quorum")
_TAG_LENGTH: Final = 32
_MAX_SHARE_BYTES: Final = 8 * 1024


# ---------------------------------------------------------------------------
# GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 and generator 3.


def _tables() -> tuple[tuple[int, ...], tuple[int, ...]]:
    exp = [0] * 510
    log = [0] * 256
    value = 1
    for power in range(255):
        exp[power] = exp[power + 255] = value
        log[value] = power
        doubled = value << 1
        if doubled & 0x100:
            doubled ^= 0x11B
        value ^= doubled  # multiply by the generator 3 = x + 1
    return tuple(exp), tuple(log)


_EXP, _LOG = _tables()


def _mul(left: int, right: int) -> int:
    if left == 0 or right == 0:
        return 0
    return _EXP[_LOG[left] + _LOG[right]]


def _div(left: int, right: int) -> int:
    """``left / right`` for nonzero operands (all callers guarantee it)."""
    return _EXP[(_LOG[left] - _LOG[right]) % 255]


def split_secret(secret: bytes, *, threshold: int, count: int) -> list[bytearray]:
    """Shamir-split ``secret``; share ``i`` (0-based) is the polynomial at ``i+1``.

    Callers own the returned buffers and should wipe them after use.
    """
    if not 2 <= threshold <= count <= MAX_CUSTODIANS:
        raise ValueError("need 2 <= threshold <= count <= 16")
    shares = [bytearray(len(secret)) for _ in range(count)]
    for position, value in enumerate(secret):
        coefficients = bytearray(secrets.token_bytes(threshold - 1))
        try:
            for index, share in enumerate(shares):
                x = index + 1
                y = 0
                for coefficient in reversed(coefficients):
                    y = _mul(y, x) ^ coefficient
                share[position] = _mul(y, x) ^ value
        finally:
            coefficients[:] = bytes(len(coefficients))
    return shares


def combine_shares(points: Sequence[tuple[int, bytes | bytearray]]) -> bytearray:
    """Interpolate at zero from ``(x, share)`` points with distinct nonzero ``x``."""
    return _interpolate(points, 0)


def _interpolate(points: Sequence[tuple[int, bytes | bytearray]], at: int) -> bytearray:
    """The polynomial through ``points`` evaluated at ``at`` (Lagrange)."""
    xs = [x for x, _ in points]
    if (
        len(points) < 2
        or len(set(xs)) != len(xs)
        or not all(type(x) is int and 1 <= x <= 255 for x in xs)
        or len({len(share) for _, share in points}) != 1
    ):
        raise ValueError("need two or more equal-length shares at distinct points")
    secret = bytearray(len(points[0][1]))
    for x_i, share in points:
        basis = 1
        for x_j in xs:
            if x_j != x_i:
                # (at - x_j) / (x_i - x_j); subtraction is XOR in GF(2^8).
                basis = _mul(basis, _mul(at ^ x_j, _div(1, x_i ^ x_j)))
        for position, value in enumerate(share):
            secret[position] ^= _mul(basis, value)
    return secret


# ---------------------------------------------------------------------------
# Provider


@dataclass(frozen=True)
class _Quorum:
    threshold: int
    custodians: tuple[str, ...]  # HPKE key fingerprints, in share order
    algorithms: tuple[str, ...]


def _quorum_version(threshold: int, custodians: Sequence[str]) -> str:
    digest = hashlib.sha256(_VERSION_LABEL)
    digest.update(struct.pack(">BB", threshold, len(custodians)))
    for fingerprint in custodians:
        encoded = fingerprint.encode("ascii")
        digest.update(struct.pack(">H", len(encoded)) + encoded)
    return f"q{threshold}of{len(custodians)}-{digest.hexdigest()}"


def _share_binding(
    provider_id: str, key_id: str, version: str, index: int, binding_digest: bytes
) -> bytes:
    """Share ``index``'s HPKE binding; ``binding_digest`` is SHA-256(header)."""
    parts = (
        provider_id.encode("ascii"),
        key_id.encode("utf-8"),
        version.encode("ascii"),
        struct.pack(">B", index + 1),
        binding_digest,
    )
    return _SHARE_LABEL + b"".join(
        struct.pack(">I", len(part)) + part for part in parts
    )


# ---------------------------------------------------------------------------
# Distributed recovery (RFC-0025)


def _token_binding(
    request_id: str, share_binding: bytes, coordinator_key: str
) -> bytes:
    """The HPKE binding of a request's token: the request and its coordinator."""
    parts = (
        request_id.encode("ascii"),
        share_binding,
        coordinator_key.encode("ascii"),
    )
    return _TOKEN_LABEL + b"".join(
        struct.pack(">I", len(part)) + part for part in parts
    )


def _release_mac(
    token: bytes | bytearray | memoryview, request_id: str, release: bytes
) -> bytes:
    """What proves a release came from the holder of the request's token."""
    return hmac.new(
        bytes(token),
        _RESPONSE_LABEL + request_id.encode("ascii") + release,
        hashlib.sha256,
    ).digest()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: object, maximum: int) -> bytes:
    if type(value) is not str or len(value) > maximum * 2:
        raise ValueError("not a share message")
    try:
        data = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise ValueError("not a share message") from None
    if not 1 <= len(data) <= maximum:
        raise ValueError("not a share message")
    return data


def _message(text: object, schema: str, keys: set[str]) -> dict[str, object]:
    if type(text) is not str:
        raise TypeError("share messages are JSON text")
    if len(text) > _MAX_MESSAGE_BYTES:
        raise ValueError("not a share message")
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError("not a share message") from None
    if (
        not isinstance(document, dict)
        or set(document) != keys
        or document.get("schema") != schema
    ):
        raise ValueError("not a share message")
    return document


@dataclass(frozen=True)
class ShareRequest:
    """What one custodian needs to release one share, and nothing secret.

    ``binding_digest`` is the SHA-256 of the envelope's protected bytes, so a
    custodian can record exactly which envelope a release was for.
    ``token_ciphertext`` is a one-time token encrypted to the custodian, which
    authenticates their release.
    """

    request_id: str
    provider_id: str
    key_id: str
    version: str
    index: int
    custodian: str
    algorithm: str
    binding_digest: str
    coordinator_key: str
    share_ciphertext: bytes = field(repr=False)
    token_ciphertext: bytes = field(repr=False)

    def __post_init__(self) -> None:
        KeyRef(self.provider_id, self.key_id, self.version)
        if (
            type(self.request_id) is not str
            or _HEX_ID.fullmatch(self.request_id) is None
            or type(self.binding_digest) is not str
            or _HEX_DIGEST.fullmatch(self.binding_digest) is None
            or type(self.index) is not int
            or not 1 <= self.index <= MAX_CUSTODIANS
            or self.algorithm not in _HPKE_ALGORITHMS
            or type(self.custodian) is not str
            or not 1 <= len(self.custodian) <= 256
            or type(self.coordinator_key) is not str
            or type(self.share_ciphertext) is not bytes
            or not 1 <= len(self.share_ciphertext) <= _MAX_SHARE_BYTES
            or type(self.token_ciphertext) is not bytes
            or not 1 <= len(self.token_ciphertext) <= _MAX_SHARE_BYTES
        ):
            raise ValueError("not a valid share request")

    def to_json(self) -> str:
        return json.dumps(
            {
                "schema": REQUEST_SCHEMA,
                "request_id": self.request_id,
                "provider_id": self.provider_id,
                "key_id": self.key_id,
                "version": self.version,
                "index": self.index,
                "custodian": self.custodian,
                "algorithm": self.algorithm,
                "binding_digest": self.binding_digest,
                "coordinator_key": self.coordinator_key,
                "share_ciphertext": _b64(self.share_ciphertext),
                "token_ciphertext": _b64(self.token_ciphertext),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> ShareRequest:
        document = _message(
            text,
            REQUEST_SCHEMA,
            {
                "schema",
                "request_id",
                "provider_id",
                "key_id",
                "version",
                "index",
                "custodian",
                "algorithm",
                "binding_digest",
                "coordinator_key",
                "share_ciphertext",
                "token_ciphertext",
            },
        )
        try:
            return cls(
                request_id=document["request_id"],  # type: ignore[arg-type]
                provider_id=document["provider_id"],  # type: ignore[arg-type]
                key_id=document["key_id"],  # type: ignore[arg-type]
                version=document["version"],  # type: ignore[arg-type]
                index=document["index"],  # type: ignore[arg-type]
                custodian=document["custodian"],  # type: ignore[arg-type]
                algorithm=document["algorithm"],  # type: ignore[arg-type]
                binding_digest=document["binding_digest"],  # type: ignore[arg-type]
                coordinator_key=document["coordinator_key"],  # type: ignore[arg-type]
                share_ciphertext=_unb64(document["share_ciphertext"], _MAX_SHARE_BYTES),
                token_ciphertext=_unb64(document["token_ciphertext"], _MAX_SHARE_BYTES),
            )
        except TypeError:
            raise ValueError("not a valid share request") from None

    def _share_binding(self) -> bytes:
        return _share_binding(
            self.provider_id,
            self.key_id,
            self.version,
            self.index - 1,
            bytes.fromhex(self.binding_digest),
        )

    def _release_binding(self) -> bytes:
        return _RELEASE_LABEL + self.request_id.encode("ascii") + self._share_binding()

    def _token_binding(self) -> bytes:
        return _token_binding(
            self.request_id, self._share_binding(), self.coordinator_key
        )


def _decrypt_for(
    shares: HpkeRecipientProvider,
    fingerprint: str,
    algorithm: str,
    ciphertext: bytes,
    binding: bytes,
) -> SecretBuffer:
    return shares.unwrap_data_key(
        WrappedKey(
            provider_id=_SHARE_PROVIDER_ID,
            key_id=fingerprint,
            version=fingerprint,
            wrapping_algorithm=algorithm,
            opaque_bytes=ciphertext,
            metadata={},
        ),
        binding=binding,
        request=_LOCAL,
    )


def release_share(request: str, identity: PrivateKey, *, coordinator: str) -> str:
    """Custodian side: decrypt only this custodian's share for the coordinator.

    ``coordinator`` is the :attr:`RecoveryCeremony.fingerprint` the custodian
    received from the coordinator out of band, over a channel they trust (in
    person, a call, a signed ticket). A request that names any other
    coordinator key is refused, so an altered or forged request cannot
    collect the share.

    The share is re-encrypted with HPKE to the ceremony's key and bound to
    the request, so it is never in the clear outside this call, and the
    response carries a MAC under the request's one-time token, which only
    this custodian can decrypt.

    Raises:
        ValueError: The request is for another custodian or another
            coordinator, or is malformed.
        AuthenticationError: The share or the token does not authenticate:
            the request was altered.
    """
    if type(coordinator) is not str:
        raise TypeError("coordinator must be the ceremony fingerprint")
    parsed = ShareRequest.from_json(request)
    _private_kem(identity)
    fingerprint = key_version(identity.public_key())
    if fingerprint != parsed.custodian:
        raise ValueError("the request is for another custodian")
    coordinator_key = load_public_key_text(parsed.coordinator_key)
    if key_version(coordinator_key) != coordinator:
        raise ValueError("the request names another coordinator")
    shares = HpkeRecipientProvider(provider_id=_SHARE_PROVIDER_ID)
    shares.add_identity(fingerprint, identity)
    token = _decrypt_for(
        shares,
        fingerprint,
        parsed.algorithm,
        parsed.token_ciphertext,
        parsed._token_binding(),
    )
    try:
        secret = _decrypt_for(
            shares,
            fingerprint,
            parsed.algorithm,
            parsed.share_ciphertext,
            parsed._share_binding(),
        )
        try:
            releases = HpkeRecipientProvider(provider_id=_RELEASE_PROVIDER_ID)
            reference = releases.add_recipient("coordinator", coordinator_key)
            released = releases.wrap_data_key(
                secret,
                key=reference,
                binding=parsed._release_binding(),
                request=_LOCAL,
            )
        finally:
            secret.close()
        view = token.readonly_view()
        try:
            mac = _release_mac(view, parsed.request_id, released.opaque_bytes)
        finally:
            view.release()
    finally:
        token.close()
    return json.dumps(
        {
            "schema": RESPONSE_SCHEMA,
            "request_id": parsed.request_id,
            "release": _b64(released.opaque_bytes),
            "mac": _b64(mac),
        },
        sort_keys=True,
    )


_Slot = tuple[str, str, str, str]  # provider, key, version, binding digest


class RecoveryCeremony:
    """Coordinator side of a distributed recovery.

    It holds an ephemeral HPKE identity (post-quantum hybrid when the backend
    supports ML-KEM) that custodians release shares to. Attach it to a
    :class:`QuorumRecipientProvider`; an open that lacks shares then records
    the :meth:`requests` to send, and succeeds once :meth:`accept` has
    received ``threshold`` releases. Call :meth:`close` afterwards.
    """

    def __init__(self) -> None:
        kem = HpkeKem.MLKEM768_X25519 if post_quantum_available() else HpkeKem.X25519
        identity = generate_private_key(kem)
        self._releases = HpkeRecipientProvider(provider_id=_RELEASE_PROVIDER_ID)
        self._reference = self._releases.add_identity("coordinator", identity)
        self._algorithm = _SPECS[kem].algorithm
        self._public_key = public_key_text(identity.public_key())
        self._fingerprint = key_version(identity.public_key())
        self._lock = threading.Lock()
        self._requests: dict[str, ShareRequest] = {}
        self._tokens: dict[str, bytearray] = {}
        self._asked: set[tuple[_Slot, int]] = set()
        self._shares: dict[_Slot, dict[int, bytearray]] = {}
        self._released_by: dict[tuple[_Slot, int], ShareRequest] = {}
        self._rejected: list[ShareRequest] = []

    def __repr__(self) -> str:
        with self._lock:
            pending = len(self._requests)
            released = sum(len(shares) for shares in self._shares.values())
        return f"RecoveryCeremony(requests={pending}, released_shares={released})"

    @property
    def public_key(self) -> str:
        """The ephemeral key custodians release to, as shareable text."""
        return self._public_key

    @property
    def fingerprint(self) -> str:
        """The ceremony key's fingerprint, for custodians to verify.

        Give it to every custodian over a channel they trust; they pass it to
        :func:`release_share`, which refuses any other coordinator.
        """
        return self._fingerprint

    def requests(self) -> tuple[ShareRequest, ...]:
        with self._lock:
            return tuple(self._requests.values())

    @property
    def rejected(self) -> tuple[ShareRequest, ...]:
        """Requests whose released share proved inconsistent, oldest first.

        Each names the custodian (by key fingerprint) whose release did not
        lie on the recovered polynomial: investigate them.
        """
        with self._lock:
            return tuple(self._rejected)

    def accept(self, response: str) -> ShareRequest:
        """Store one custodian's release; returns the request it answers.

        Raises:
            ValueError: The response is malformed, answers no open request, or
                answers one that was already released.
            AuthenticationError: The release was not made by the request's
                custodian, or was changed.
        """
        document = _message(
            response, RESPONSE_SCHEMA, {"schema", "request_id", "release", "mac"}
        )
        request_id = str(document["request_id"])
        release = _unb64(document["release"], _MAX_SHARE_BYTES)
        mac = _unb64(document["mac"], 32)
        with self._lock:
            request = self._requests.get(request_id)
            token = None if request is None else bytes(self._tokens[request_id])
        if request is None or token is None:
            raise ValueError("the response answers no open request")
        # Only the holder of the request's token can answer it; anything
        # else is refused before it is decrypted.
        if not hmac.compare_digest(mac, _release_mac(token, request_id, release)):
            raise AuthenticationError()
        slot = (
            request.provider_id,
            request.key_id,
            request.version,
            request.binding_digest,
        )
        with self._lock:
            if request.index - 1 in self._shares.get(slot, {}):
                raise ValueError("this share was already released")
        secret = self._releases.unwrap_data_key(
            WrappedKey(
                provider_id=_RELEASE_PROVIDER_ID,
                key_id="coordinator",
                version=str(self._reference.version),
                wrapping_algorithm=self._algorithm,
                opaque_bytes=release,
                metadata={},
            ),
            binding=request._release_binding(),
            request=_LOCAL,
        )
        view = secret.readonly_view()
        try:
            share = bytearray(view)
        finally:
            view.release()
            secret.close()
        with self._lock:
            # Never replace a release: the first authenticated one stands.
            if (
                self._shares.setdefault(slot, {}).setdefault(request.index - 1, share)
                is not share
            ):
                share[:] = bytes(len(share))
                raise ValueError("this share was already released")
            self._released_by[(slot, request.index - 1)] = request
        return request

    def close(self) -> None:
        """Wipe every released share and forget the requests."""
        with self._lock:
            for shares in self._shares.values():
                for share in shares.values():
                    share[:] = bytes(len(share))
            self._shares.clear()
            for token in self._tokens.values():
                token[:] = bytes(len(token))
            self._tokens.clear()
            self._requests.clear()
            self._asked.clear()
            self._released_by.clear()
            self._rejected.clear()

    def _reject(self, slot: _Slot, index: int) -> None:
        """Discard an inconsistent release and record whose it was."""
        with self._lock:
            share = self._shares.get(slot, {}).pop(index, None)
            if share is not None:
                share[:] = bytes(len(share))
            request = self._released_by.pop((slot, index), None)
            if request is not None:
                self._rejected.append(request)

    def _released(self, slot: _Slot) -> dict[int, bytes]:
        with self._lock:
            return {
                index: bytes(share)
                for index, share in self._shares.get(slot, {}).items()
            }

    def _ask(
        self,
        slot: _Slot,
        quorum: _Quorum,
        entries: Sequence[bytes],
        missing: Sequence[int],
        shares: HpkeRecipientProvider,
    ) -> None:
        provider_id, key_id, version, digest = slot
        with self._lock:
            for index in missing:
                if (slot, index) in self._asked:
                    continue
                self._asked.add((slot, index))
                request_id = secrets.token_hex(16)
                fingerprint = quorum.custodians[index]
                token = bytearray(secrets.token_bytes(_TOKEN_LENGTH))
                with SecretBytes(bytes(token)) as secret:
                    sealed = shares.wrap_data_key(
                        secret,
                        key=KeyRef(_SHARE_PROVIDER_ID, fingerprint, fingerprint),
                        binding=_token_binding(
                            request_id,
                            _share_binding(
                                provider_id,
                                key_id,
                                version,
                                index,
                                bytes.fromhex(digest),
                            ),
                            self._public_key,
                        ),
                        request=_LOCAL,
                    )
                request = ShareRequest(
                    request_id=request_id,
                    provider_id=provider_id,
                    key_id=key_id,
                    version=version,
                    index=index + 1,
                    custodian=fingerprint,
                    algorithm=quorum.algorithms[index],
                    binding_digest=digest,
                    coordinator_key=self._public_key,
                    share_ciphertext=entries[index],
                    token_ciphertext=sealed.opaque_bytes,
                )
                self._requests[request_id] = request
                self._tokens[request_id] = token


def _integrity_tag(data_key: bytes | bytearray, body: bytes, binding: bytes) -> bytes:
    """HMAC-SHA-256 over the wrapped structure under a key derived from the DEK."""
    key = hmac.new(bytes(data_key), _INTEGRITY_LABEL, hashlib.sha256).digest()
    return hmac.new(
        key, hashlib.sha256(binding).digest() + body, hashlib.sha256
    ).digest()


class QuorumRecipientProvider:
    """A thread-safe ``KeyProvider`` that needs ``threshold`` of ``n`` custodians."""

    def __init__(
        self,
        *,
        provider_id: str = DEFAULT_PROVIDER_ID,
        ceremony: RecoveryCeremony | None = None,
    ) -> None:
        if ceremony is not None and not isinstance(ceremony, RecoveryCeremony):
            raise TypeError("ceremony must be a RecoveryCeremony")
        self._ceremony = ceremony
        self._provider_id = validate_provider_id(provider_id)
        self._shares = HpkeRecipientProvider(provider_id=_SHARE_PROVIDER_ID)
        self._lock = threading.Lock()
        self._quorums: dict[str, dict[str, _Quorum]] = {}
        self._identities: set[str] = set()

    def __repr__(self) -> str:
        with self._lock:
            count = sum(len(versions) for versions in self._quorums.values())
            identities = len(self._identities)
        return (
            f"QuorumRecipientProvider(provider_id={self._provider_id!r}, "
            f"quorums={count}, custodian_identities={identities})"
        )

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def add_quorum(
        self, key_id: str, custodians: Sequence[PublicKey], *, threshold: int
    ) -> KeyRef:
        """Register a quorum version; the newest one is what ``key_id`` names."""
        if isinstance(custodians, str | bytes) or not isinstance(custodians, Sequence):
            raise TypeError("custodians must be a sequence of public keys")
        if type(threshold) is not int:
            raise TypeError("threshold must be an integer")
        if not 2 <= threshold <= len(custodians) <= MAX_CUSTODIANS:
            raise ValueError("need 2 <= threshold <= custodians <= 16")
        fingerprints = tuple(key_version(public_key) for public_key in custodians)
        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError("custodians must be distinct keys")
        algorithms = tuple(
            _SPECS[_public_kem(public_key)].algorithm for public_key in custodians
        )
        version = _quorum_version(threshold, fingerprints)
        reference = KeyRef(self._provider_id, key_id, version)
        for fingerprint, public_key in zip(fingerprints, custodians, strict=True):
            self._shares.add_recipient(fingerprint, public_key)
        with self._lock:
            versions = self._quorums.setdefault(key_id, {})
            versions.pop(version, None)
            versions[version] = _Quorum(threshold, fingerprints, algorithms)
        return reference

    def add_custodian_identity(self, private_key: PrivateKey) -> str:
        """Make one custodian's private key available for recovery.

        Returns the custodian's fingerprint. Any quorum that includes the
        custodian can use it.
        """
        _private_kem(private_key)
        fingerprint = key_version(private_key.public_key())
        self._shares.add_identity(fingerprint, private_key)
        with self._lock:
            self._identities.add(fingerprint)
        return fingerprint

    def _quorum(self, key_id: str, version: str | None) -> tuple[str, _Quorum]:
        with self._lock:
            versions = self._quorums.get(key_id, {})
            if version is None and versions:
                version = next(reversed(versions))
            quorum = versions.get(version) if version is not None else None
        if version is None or quorum is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return version, quorum

    def _available(self, quorum: _Quorum) -> list[int]:
        with self._lock:
            return [
                index
                for index, fingerprint in enumerate(quorum.custodians)
                if fingerprint in self._identities
            ]

    # ------------------------------------------------------------------
    # KeyProvider protocol

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        version, quorum = self._quorum(key.key_id, key.version)
        capabilities = {KeyCapability.WRAP}
        if len(self._available(quorum)) >= quorum.threshold:
            capabilities.add(KeyCapability.UNWRAP)
        return KeyDescription(
            key=KeyRef(self._provider_id, key.key_id, version),
            capabilities=frozenset(capabilities),
            state=ProviderKeyState.ENABLED,
            observed_at=datetime.now(UTC),
        )

    def wrap_data_key(
        self,
        data_key: ReadOnlySecret,
        *,
        key: KeyRef,
        binding: bytes,
        request: ProviderRequest,
    ) -> WrappedKey:
        if key.provider_id != self._provider_id or key.version is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        version, quorum = self._quorum(key.key_id, key.version)
        view = data_key.readonly_view()
        try:
            shares = split_secret(
                bytes(view),
                threshold=quorum.threshold,
                count=len(quorum.custodians),
            )
            secret_copy = bytearray(view)
        finally:
            view.release()
        parts = [struct.pack(">BBB", _FORMAT_VERSION, quorum.threshold, len(shares))]
        try:
            for index, (fingerprint, share) in enumerate(
                zip(quorum.custodians, shares, strict=True)
            ):
                with SecretBytes(bytes(share)) as secret:
                    wrapped = self._shares.wrap_data_key(
                        secret,
                        key=KeyRef(_SHARE_PROVIDER_ID, fingerprint, fingerprint),
                        binding=_share_binding(
                            self._provider_id,
                            key.key_id,
                            version,
                            index,
                            hashlib.sha256(binding).digest(),
                        ),
                        request=request,
                    )
                parts.append(struct.pack(">H", len(wrapped.opaque_bytes)))
                parts.append(wrapped.opaque_bytes)
            body = b"".join(parts)
            tag = _integrity_tag(secret_copy, body, binding)
        finally:
            for share in shares:
                share[:] = bytes(len(share))
            secret_copy[:] = bytes(len(secret_copy))
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=body + tag,
            metadata={},
        )

    @staticmethod
    def _parse(body: bytes, quorum: _Quorum) -> list[bytes]:
        opaque = body
        if len(opaque) < 3:
            raise AuthenticationError()
        format_version, threshold, count = struct.unpack(">BBB", opaque[:3])
        if (format_version, threshold, count) != (
            _FORMAT_VERSION,
            quorum.threshold,
            len(quorum.custodians),
        ):
            raise AuthenticationError()
        entries: list[bytes] = []
        offset = 3
        for _ in range(count):
            if offset + 2 > len(opaque):
                raise AuthenticationError()
            (length,) = struct.unpack(">H", opaque[offset : offset + 2])
            offset += 2
            if not 1 <= length <= _MAX_SHARE_BYTES or offset + length > len(opaque):
                raise AuthenticationError()
            entries.append(opaque[offset : offset + length])
            offset += length
        if offset != len(opaque):
            raise AuthenticationError()
        return entries

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        if wrapped_key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        version, quorum = self._quorum(wrapped_key.key_id, wrapped_key.version)
        body = wrapped_key.opaque_bytes[:-_TAG_LENGTH]
        tag = wrapped_key.opaque_bytes[-_TAG_LENGTH:]
        entries = self._parse(body, quorum)
        digest = hashlib.sha256(binding).digest()
        # Local shares are decrypted here under their AEAD binding, so they
        # are trusted; released shares come from custodians and are not.
        available = self._available(quorum)[: quorum.threshold]
        slot = (self._provider_id, wrapped_key.key_id, version, digest.hex())
        released = self._ceremony._released(slot) if self._ceremony is not None else {}
        offered = sorted(index for index in released if index not in available)
        need = quorum.threshold - len(available)
        if len(offered) < need:
            if self._ceremony is not None:
                have = set(available) | set(released)
                missing = [i for i in range(len(entries)) if i not in have]
                self._ceremony._ask(slot, quorum, entries, missing, self._shares)
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        points: list[tuple[int, bytearray]] = []
        try:
            for index in available:
                fingerprint = quorum.custodians[index]
                share = self._shares.unwrap_data_key(
                    WrappedKey(
                        provider_id=_SHARE_PROVIDER_ID,
                        key_id=fingerprint,
                        version=fingerprint,
                        wrapping_algorithm=quorum.algorithms[index],
                        opaque_bytes=entries[index],
                        metadata={},
                    ),
                    binding=_share_binding(
                        self._provider_id, wrapped_key.key_id, version, index, digest
                    ),
                    request=request,
                )
                view = share.readonly_view()
                try:
                    points.append((index + 1, bytearray(view)))
                finally:
                    view.release()
                    share.close()
            # At most C(16, 8) = 12,870 combinations, each a few hundred
            # table lookups and one HMAC.
            for chosen in itertools.combinations(offered, need):
                extra = [(i + 1, bytearray(released[i])) for i in chosen]
                attempt = points + extra
                try:
                    # A release of the wrong length cannot be a share.
                    if len({len(share) for _, share in attempt}) != 1:
                        continue
                    secret = combine_shares(attempt)
                    try:
                        if hmac.compare_digest(
                            tag, _integrity_tag(secret, body, binding)
                        ):
                            self._audit_releases(slot, attempt, released, chosen)
                            return SecretBytes(bytes(secret))
                    finally:
                        secret[:] = bytes(len(secret))
                finally:
                    for _, value in extra:
                        value[:] = bytes(len(value))
            raise AuthenticationError()
        finally:
            for _, value in points:
                value[:] = bytes(len(value))

    def _audit_releases(
        self,
        slot: _Slot,
        points: Sequence[tuple[int, bytearray]],
        released: dict[int, bytes],
        chosen: Sequence[int],
    ) -> None:
        """Reject every unused release that misses the recovered polynomial."""
        for index in sorted(set(released) - set(chosen)):
            expected = _interpolate(points, index + 1)
            try:
                if not hmac.compare_digest(bytes(expected), released[index]):
                    # The ceremony exists: released shares come only from it.
                    cast(RecoveryCeremony, self._ceremony)._reject(slot, index)
            finally:
                expected[:] = bytes(len(expected))

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        return ProviderHealth(
            provider_id=self._provider_id,
            status=ProviderHealthStatus.HEALTHY,
            observed_at=datetime.now(UTC),
        )


__all__ = [
    "DEFAULT_PROVIDER_ID",
    "MAX_CUSTODIANS",
    "REQUEST_SCHEMA",
    "RESPONSE_SCHEMA",
    "WRAPPING_ALGORITHM",
    "QuorumRecipientProvider",
    "RecoveryCeremony",
    "ShareRequest",
    "combine_shares",
    "release_share",
    "split_secret",
]
