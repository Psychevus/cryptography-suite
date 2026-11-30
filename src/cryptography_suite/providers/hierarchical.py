"""Hierarchical keys: one key-service call per branch key, not per envelope.

At scale, calling a key service for every envelope costs latency, money,
and quota. A ``HierarchicalKeyProvider`` (RFC-0026) puts a *branch key*
between the root key in the key service and the envelopes:

* A branch key is 32 random bytes, wrapped by the root ``KeyProvider`` (a
  cloud KMS, Vault, an HSM) and stored, wrapped, in a :class:`BranchKeyStore`.
  Each branch (a tenant, a dataset, a region) has an active version;
  creating a new version is rotation.
* The first wrap or unwrap that needs a branch key unwraps it through the
  root provider, once, and keeps it in a bounded in-memory cache: entries
  expire after ``cache_ttl`` seconds, can be limited to ``max_uses``
  operations, and the least recently used are evicted beyond
  ``max_cache_entries``. Evicted material is overwritten. Concurrent misses
  for the same branch key share one root call.
* Each envelope's data key is wrapped locally with AES-256-GCM under a key
  derived by HKDF-SHA256 from the branch key and a fresh 128-bit salt, and
  bound to the branch identity and the envelope's protected header.

Envelopes record the branch identifier and the exact branch key version, so
rotation never strands one. The root key service still authorizes and logs
every branch-key unwrap; exposure of a cached branch key is bounded by the
cache limits.

The branch-key store is untrusted for integrity: a record is used only if it
was wrapped by the configured root key (its provider and key, directly or
through the alias the root provider resolves, and its version when the root
key pins one), so a record that another tenant wrapped under its own key is
refused before the root is asked to unwrap it. A party that can both wrap
under the root key and write to the store can still plant a branch key it
knows; keep store writes with the key administrators, and prefer a root
whose wrap needs authorization (a key service) over a public HPKE key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .._internal.secrets import SecretBytes
from .._internal.validation import validate_provider_id
from ..errors import AuthenticationError, ErrorCode, OperationalError, ProviderError
from .base import KeyProvider, ReadOnlySecret, SecretBuffer
from .models import (
    KeyCapability,
    KeyDescription,
    KeyRef,
    ProviderHealth,
    ProviderKeyState,
    ProviderRequest,
    WrappedKey,
)

DEFAULT_PROVIDER_ID: Final = "cryptography-suite.hierarchical"
WRAPPING_ALGORITHM: Final = "cs4-hierarchical-hkdf-sha256-aes-256-gcm"
RECORD_SCHEMA: Final = "cs-branch-key/1"

_BRANCH_KEY_LENGTH: Final = 32
_SALT_LENGTH: Final = 16
_NONCE_LENGTH: Final = 12
_ROOT_LABEL: Final = b"cryptography-suite/v4 branch key\x00"
_DERIVE_LABEL: Final = b"cryptography-suite/v4 branch wrap\x00"
_AAD_LABEL: Final = b"cryptography-suite/v4 branch binding\x00"
_MAX_TTL_SECONDS: Final = 3600.0
_MAX_CACHE_ENTRIES: Final = 65536
_MAX_RECORD_TEXT: Final = 256 * 1024
# How often a thread waiting for another's root call checks its own
# deadline and cancellation.
_GATE_POLL_SECONDS: Final = 0.05


def _acquire(gate: threading.Lock, request: ProviderRequest) -> None:
    """Wait for ``gate`` within the caller's own deadline and cancellation."""
    while True:
        if request.cancel is not None and request.cancel():
            raise OperationalError(ErrorCode.CANCELLED)
        wait = _GATE_POLL_SECONDS
        if request.deadline is not None:
            remaining = (request.deadline - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                raise ProviderError(ErrorCode.PROVIDER_TIMEOUT, retryable=True)
            wait = min(wait, remaining)
        if gate.acquire(timeout=wait):
            return


def _length_prefixed(*parts: str) -> bytes:
    return b"".join(
        struct.pack(">I", len(encoded)) + encoded
        for encoded in (part.encode("utf-8") for part in parts)
    )


@dataclass(frozen=True)
class BranchKeyRecord:
    """A branch key version as stored: only its root-wrapped form."""

    branch_id: str
    version: str
    wrapped: WrappedKey
    created_at: datetime

    def __post_init__(self) -> None:
        KeyRef("validation.branch", self.branch_id, self.version)
        if not isinstance(self.wrapped, WrappedKey):
            raise TypeError("wrapped must be a WrappedKey")
        if not isinstance(self.created_at, datetime) or self.created_at.tzinfo is None:
            raise ValueError("created_at must be an aware datetime")

    def to_json(self) -> str:
        """Serialize for a persistent store (contains no plaintext key)."""
        wrapped = self.wrapped
        return json.dumps(
            {
                "schema": RECORD_SCHEMA,
                "branch_id": self.branch_id,
                "version": self.version,
                "created_at": self.created_at.isoformat(),
                "root": {
                    "provider_id": wrapped.provider_id,
                    "key_id": wrapped.key_id,
                    "version": wrapped.version,
                    "wrapping_algorithm": wrapped.wrapping_algorithm,
                    "opaque": base64.b64encode(wrapped.opaque_bytes).decode(),
                    "metadata": dict(wrapped.metadata),
                },
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> BranchKeyRecord:
        if type(text) is not str:
            raise TypeError("a branch key record is JSON text")
        if len(text) > _MAX_RECORD_TEXT:
            raise ValueError("not a branch key record")
        try:
            document = json.loads(text)
            if (
                not isinstance(document, dict)
                or document.get("schema") != RECORD_SCHEMA
            ):
                raise ValueError("not a branch key record")
            root = document["root"]
            return cls(
                branch_id=document["branch_id"],
                version=document["version"],
                created_at=datetime.fromisoformat(document["created_at"]),
                wrapped=WrappedKey(
                    provider_id=root["provider_id"],
                    key_id=root["key_id"],
                    version=root["version"],
                    wrapping_algorithm=root["wrapping_algorithm"],
                    opaque_bytes=base64.b64decode(root["opaque"], validate=True),
                    metadata=root["metadata"],
                ),
            )
        except (KeyError, TypeError, ValueError, RecursionError, binascii.Error):
            raise ValueError("not a branch key record") from None


@runtime_checkable
class BranchKeyStore(Protocol):
    """Durable storage of root-wrapped branch keys.

    Implementations persist :class:`BranchKeyRecord` values (for example as
    :meth:`BranchKeyRecord.to_json` text in a database). ``put`` must never
    replace an existing version.
    """

    def put(self, record: BranchKeyRecord, *, active: bool) -> None: ...

    def get(self, branch_id: str, version: str) -> BranchKeyRecord | None: ...

    def active(self, branch_id: str) -> BranchKeyRecord | None: ...


class InMemoryBranchKeyStore:
    """A thread-safe reference store, for tests and single-process services."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], BranchKeyRecord] = {}
        self._active: dict[str, str] = {}

    def put(self, record: BranchKeyRecord, *, active: bool) -> None:
        key = (record.branch_id, record.version)
        with self._lock:
            if key in self._records:
                raise ValueError("a branch key version is immutable")
            self._records[key] = record
            if active:
                self._active[record.branch_id] = record.version

    def get(self, branch_id: str, version: str) -> BranchKeyRecord | None:
        with self._lock:
            return self._records.get((branch_id, version))

    def active(self, branch_id: str) -> BranchKeyRecord | None:
        with self._lock:
            version = self._active.get(branch_id)
            return None if version is None else self._records[(branch_id, version)]


@dataclass
class _CacheEntry:
    material: bytearray
    expires_at: float
    uses: int = 0


class HierarchicalKeyProvider:
    """A thread-safe ``KeyProvider`` that wraps data keys under branch keys."""

    def __init__(
        self,
        *,
        store: BranchKeyStore,
        root: KeyProvider,
        root_key: KeyRef,
        provider_id: str = DEFAULT_PROVIDER_ID,
        cache_ttl: float = 300.0,
        max_cache_entries: int = 1024,
        max_uses: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(store, BranchKeyStore):
            raise TypeError("store must implement BranchKeyStore")
        if not isinstance(root, KeyProvider):
            raise TypeError("root must implement KeyProvider")
        if not isinstance(root_key, KeyRef) or root_key.provider_id != root.provider_id:
            raise ValueError("root_key must name a key of the root provider")
        if type(cache_ttl) not in (int, float) or not 0 < cache_ttl <= _MAX_TTL_SECONDS:
            raise ValueError("cache_ttl must be in (0, 3600] seconds")
        if type(max_cache_entries) is not int or not 1 <= max_cache_entries <= (
            _MAX_CACHE_ENTRIES
        ):
            raise ValueError("max_cache_entries must be 1..65536")
        if max_uses is not None and (type(max_uses) is not int or max_uses < 1):
            raise ValueError("max_uses must be a positive integer or None")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._provider_id = validate_provider_id(provider_id)
        self._store = store
        self._root = root
        self._root_key = root_key
        self._ttl = float(cache_ttl)
        self._max_entries = max_cache_entries
        self._max_uses = max_uses
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[str, str], _CacheEntry] = OrderedDict()
        self._fetching: dict[tuple[str, str], threading.Lock] = {}
        self._root_calls = 0

    def __repr__(self) -> str:
        with self._lock:
            cached = len(self._cache)
        return (
            f"HierarchicalKeyProvider(provider_id={self._provider_id!r}, "
            f"cached_branch_keys={cached})"
        )

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @property
    def root_calls(self) -> int:
        """How many times a branch key was unwrapped through the root."""
        with self._lock:
            return self._root_calls

    # ------------------------------------------------------------------
    # Branch keys

    def _root_binding(self, branch_id: str, version: str) -> bytes:
        return _ROOT_LABEL + _length_prefixed(self._provider_id, branch_id, version)

    def create_branch_key(
        self, branch_id: str, *, request: ProviderRequest | None = None
    ) -> KeyRef:
        """Create and activate a new version of ``branch_id`` (also rotation)."""
        version = f"bk-{secrets.token_hex(16)}"
        reference = KeyRef(self._provider_id, branch_id, version)
        request = request or ProviderRequest(
            deadline=None, cancel=None, operation_id="op_branch_key"
        )
        root = self._root.describe_key(self._root_key, request=request)
        if KeyCapability.WRAP not in root.capabilities or root.key.version is None:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        with SecretBytes(secrets.token_bytes(_BRANCH_KEY_LENGTH)) as material:
            wrapped = self._root.wrap_data_key(
                material,
                key=root.key,
                binding=self._root_binding(branch_id, version),
                request=request,
            )
        self._store.put(
            BranchKeyRecord(branch_id, version, wrapped, datetime.now(UTC)),
            active=True,
        )
        return reference

    def clear_cache(self) -> None:
        """Overwrite and drop every cached branch key."""
        with self._lock:
            for entry in self._cache.values():
                entry.material[:] = bytes(len(entry.material))
            self._cache.clear()

    def _record(self, branch_id: str, version: str) -> BranchKeyRecord:
        record = self._store.get(branch_id, version)
        if record is None or record.branch_id != branch_id or record.version != version:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return record

    def _cached(self, key: tuple[str, str]) -> bytes | None:
        """Material for ``key`` if a live entry exists; counts the use."""
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            if self._clock() >= entry.expires_at or (
                self._max_uses is not None and entry.uses >= self._max_uses
            ):
                entry.material[:] = bytes(len(entry.material))
                del self._cache[key]
                return None
            entry.uses += 1
            self._cache.move_to_end(key)
            return bytes(entry.material)

    def _material(
        self, branch_id: str, version: str, request: ProviderRequest
    ) -> bytes:
        key = (branch_id, version)
        cached = self._cached(key)
        if cached is not None:
            return cached
        with self._lock:
            gate = self._fetching.setdefault(key, threading.Lock())
        # One root call per branch key, however many threads miss at once;
        # each waiter keeps to its own deadline.
        _acquire(gate, request)
        try:
            try:
                cached = self._cached(key)
                if cached is not None:
                    return cached
                material = self._unwrap_branch_key(branch_id, version, request)
                # Copy before the cache shares the buffer: once the lock is
                # released, another thread's eviction or clear_cache() may
                # overwrite it with zeros, and a copy taken then would wrap
                # data keys under a publicly known key.
                result = bytes(material)
                with self._lock:
                    self._root_calls += 1
                    self._cache[key] = _CacheEntry(
                        material, self._clock() + self._ttl, uses=1
                    )
                    while len(self._cache) > self._max_entries:
                        _, evicted = self._cache.popitem(last=False)
                        evicted.material[:] = bytes(len(evicted.material))
                return result
            finally:
                # Waiters already hold this gate; later misses find the cache.
                with self._lock:
                    self._fetching.pop(key, None)
        finally:
            gate.release()

    def _unwrap_branch_key(
        self, branch_id: str, version: str, request: ProviderRequest
    ) -> bytearray:
        record = self._record(branch_id, version)
        self._check_root(record.wrapped, request)
        secret = self._root.unwrap_data_key(
            record.wrapped,
            binding=self._root_binding(branch_id, version),
            request=request,
        )
        view = secret.readonly_view()
        try:
            material = bytearray(view)
        finally:
            view.release()
            secret.close()
        if len(material) != _BRANCH_KEY_LENGTH:
            material[:] = bytes(len(material))
            raise AuthenticationError()
        return material

    def _check_root(self, wrapped: WrappedKey, request: ProviderRequest) -> None:
        """Refuse a record that the configured root key did not wrap."""
        pinned = self._root_key
        if wrapped.provider_id != pinned.provider_id or (
            pinned.version is not None and wrapped.version != pinned.version
        ):
            raise AuthenticationError()
        if wrapped.key_id == pinned.key_id:
            return
        # The root key may be configured by an alias or short name, and
        # wrapped under the identifier the root provider resolves it to.
        resolved = self._root.describe_key(
            KeyRef(pinned.provider_id, pinned.key_id), request=request
        )
        if wrapped.key_id != resolved.key.key_id:
            raise AuthenticationError()

    def _wrapping_key(
        self, material: bytes, salt: bytes, branch_id: str, version: str
    ) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=_DERIVE_LABEL
            + _length_prefixed(self._provider_id, branch_id, version),
        ).derive(material)

    # ------------------------------------------------------------------
    # KeyProvider protocol

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        if key.provider_id != self._provider_id:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        if key.version is None:
            record = self._store.active(key.key_id)
            if record is None or record.branch_id != key.key_id:
                raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        else:
            record = self._record(key.key_id, key.version)
        return KeyDescription(
            key=KeyRef(self._provider_id, record.branch_id, record.version),
            capabilities=frozenset({KeyCapability.WRAP, KeyCapability.UNWRAP}),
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
        material = self._material(key.key_id, key.version, request)
        salt = secrets.token_bytes(_SALT_LENGTH)
        nonce = secrets.token_bytes(_NONCE_LENGTH)
        aead = AESGCM(self._wrapping_key(material, salt, key.key_id, key.version))
        view = data_key.readonly_view()
        try:
            sealed = aead.encrypt(
                nonce, bytes(view), _AAD_LABEL + hashlib.sha256(binding).digest()
            )
        finally:
            view.release()
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=salt + nonce + sealed,
            metadata={},
        )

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
        opaque = wrapped_key.opaque_bytes
        if len(opaque) <= _SALT_LENGTH + _NONCE_LENGTH:
            raise AuthenticationError()
        material = self._material(wrapped_key.key_id, wrapped_key.version, request)
        salt = opaque[:_SALT_LENGTH]
        nonce = opaque[_SALT_LENGTH : _SALT_LENGTH + _NONCE_LENGTH]
        aead = AESGCM(
            self._wrapping_key(material, salt, wrapped_key.key_id, wrapped_key.version)
        )
        try:
            plaintext = aead.decrypt(
                nonce,
                opaque[_SALT_LENGTH + _NONCE_LENGTH :],
                _AAD_LABEL + hashlib.sha256(binding).digest(),
            )
        except InvalidTag:
            raise AuthenticationError() from None
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        root = self._root.health_check(request=request)
        return ProviderHealth(
            provider_id=self._provider_id,
            status=root.status,
            observed_at=root.observed_at,
        )


__all__ = [
    "DEFAULT_PROVIDER_ID",
    "RECORD_SCHEMA",
    "WRAPPING_ALGORITHM",
    "BranchKeyRecord",
    "BranchKeyStore",
    "HierarchicalKeyProvider",
    "InMemoryBranchKeyStore",
]
