"""Test-only key provider. Never shipped; see RFC-0006 provider tiers."""

from __future__ import annotations

import hashlib
import secrets
from collections import defaultdict, deque
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography_suite import AuthenticationError, ErrorCode, KeyRef, ProviderError
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    ReadOnlySecret,
    SecretBuffer,
    WrappedKey,
)

WRAPPING_ALGORITHM = "test-aes256gcm-binding-sha256"


class BorrowedSecret:
    def __init__(self, value: bytes) -> None:
        self._value = bytearray(value)
        self.closed = False

    def __len__(self) -> int:
        return len(self._value)

    def readonly_view(self) -> memoryview:
        if self.closed:
            raise ValueError("closed")
        return memoryview(self._value).toreadonly()

    def close(self) -> None:
        self._value[:] = bytes(len(self._value))
        self.closed = True


class FakeKeyProvider:
    """In-memory wrapping keys with explicit versions and fault injection.

    Wrapping is AES-256-GCM under a per-version key with the SHA-256 of the
    binding as AAD, so any change to the protected header makes unwrap fail
    exactly as a real KMS encryption-context mismatch would.
    """

    def __init__(self, provider_id: str = "test.fake") -> None:
        self._provider_id = provider_id
        self._keys: dict[str, dict[str, bytes]] = {}
        self._states: dict[tuple[str, str], ProviderKeyState] = {}
        self._capabilities: dict[tuple[str, str], frozenset[KeyCapability]] = {}
        self.faults: defaultdict[str, deque[BaseException]] = defaultdict(deque)
        self.calls: list[str] = []
        self.bindings: list[bytes] = []
        self.secrets_seen: list[ReadOnlySecret] = []

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def add_key(
        self,
        key_id: str,
        version: str = "1",
        *,
        state: ProviderKeyState = ProviderKeyState.ENABLED,
        capabilities: frozenset[KeyCapability] = frozenset(
            {KeyCapability.WRAP, KeyCapability.UNWRAP}
        ),
    ) -> KeyRef:
        self._keys.setdefault(key_id, {})[version] = secrets.token_bytes(32)
        self._states[(key_id, version)] = state
        self._capabilities[(key_id, version)] = capabilities
        return KeyRef(self._provider_id, key_id, version)

    def set_state(self, key_id: str, version: str, state: ProviderKeyState) -> None:
        self._states[(key_id, version)] = state

    def inject(self, operation: str, *errors: BaseException) -> None:
        self.faults[operation].extend(errors)

    def _maybe_fail(self, operation: str) -> None:
        self.calls.append(operation)
        queue = self.faults[operation]
        if queue:
            raise queue.popleft()

    def _kek(self, key_id: str, version: str) -> bytes:
        try:
            return self._keys[key_id][version]
        except KeyError:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND) from None

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        self._maybe_fail("describe_key")
        versions = self._keys.get(key.key_id)
        if not versions:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        version = key.version or max(versions, key=int)
        if version not in versions:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return KeyDescription(
            key=KeyRef(self._provider_id, key.key_id, version),
            capabilities=self._capabilities[(key.key_id, version)],
            state=self._states[(key.key_id, version)],
            observed_at=datetime.now(timezone.utc),
        )

    def wrap_data_key(
        self,
        data_key: ReadOnlySecret,
        *,
        key: KeyRef,
        binding: bytes,
        request: ProviderRequest,
    ) -> WrappedKey:
        del request
        self._maybe_fail("wrap_data_key")
        assert key.version is not None
        self.bindings.append(binding)
        self.secrets_seen.append(data_key)
        nonce = secrets.token_bytes(12)
        view = data_key.readonly_view()
        try:
            ciphertext = AESGCM(self._kek(key.key_id, key.version)).encrypt(
                nonce, bytes(view), hashlib.sha256(binding).digest()
            )
        finally:
            view.release()
        return WrappedKey(
            provider_id=self._provider_id,
            key_id=key.key_id,
            version=key.version,
            wrapping_algorithm=WRAPPING_ALGORITHM,
            opaque_bytes=nonce + ciphertext,
            metadata={},
        )

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        del request
        self._maybe_fail("unwrap_data_key")
        self.bindings.append(binding)
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        kek = self._kek(wrapped_key.key_id, wrapped_key.version)
        data = wrapped_key.opaque_bytes
        try:
            plaintext = AESGCM(kek).decrypt(
                data[:12], data[12:], hashlib.sha256(binding).digest()
            )
        except InvalidTag:
            raise AuthenticationError() from None
        return BorrowedSecret(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        self._maybe_fail("health_check")
        return ProviderHealth(
            provider_id=self._provider_id,
            status=ProviderHealthStatus.HEALTHY,
            observed_at=datetime.now(timezone.utc),
        )


class ListAuditSink:
    def __init__(self) -> None:
        self.events: list[object] = []
        self.fail = False

    def emit(self, event: object) -> None:
        if self.fail:
            raise RuntimeError("audit backend unavailable: secret-token-123")
        self.events.append(event)


class MemorySink:
    """In-memory TransactionalSink used to observe stream behaviour."""

    def __init__(self, max_write_size: int = 1 << 20) -> None:
        self.max_write_size = max_write_size
        self.staged = bytearray()
        self.committed: bytes | None = None
        self.aborted = False
        self.writes = 0

    def write(self, chunk: bytes) -> None:
        assert self.committed is None and not self.aborted
        assert len(chunk) <= self.max_write_size
        self.writes += 1
        self.staged += chunk

    def commit(self) -> None:
        assert self.committed is None and not self.aborted
        self.committed = bytes(self.staged)

    def abort(self) -> None:
        if self.committed is None:
            self.aborted = True
            self.staged.clear()
