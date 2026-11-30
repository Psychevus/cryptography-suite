"""Hierarchical keys (RFC-0026): one root key-service call per branch key."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    AuthenticationError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite._internal.secrets import SecretBytes
from cryptography_suite.errors import OperationalError
from cryptography_suite.providers import (
    KeyCapability,
    ProviderHealthStatus,
    ProviderRequest,
    WrappedKey,
)
from cryptography_suite.providers import hierarchical as hierarchical_module
from cryptography_suite.providers.conformance import CHECKS, verify_provider
from cryptography_suite.providers.hierarchical import (
    DEFAULT_PROVIDER_ID,
    WRAPPING_ALGORITHM,
    BranchKeyRecord,
    HierarchicalKeyProvider,
    InMemoryBranchKeyStore,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="orders")
REQUEST = ProviderRequest(deadline=None, cancel=None, operation_id="op_branch")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _setup(
    **options: Any,
) -> tuple[HierarchicalKeyProvider, FakeKeyProvider, InMemoryBranchKeyStore]:
    kms = FakeKeyProvider("test.kms")
    root_key = kms.add_key("root")
    store = InMemoryBranchKeyStore()
    provider = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "root"), **options
    )
    assert root_key.version == "1"
    return provider, kms, store


def _kms_unwraps(kms: FakeKeyProvider) -> int:
    return kms.calls.count("unwrap_data_key")


def _wrap(
    provider: HierarchicalKeyProvider, key: KeyRef, binding: bytes = b"h"
) -> WrappedKey:
    with SecretBytes(bytes(range(32))) as dek:
        return provider.wrap_data_key(dek, key=key, binding=binding, request=REQUEST)


def _unwrap(
    provider: HierarchicalKeyProvider, wrapped: WrappedKey, binding: bytes = b"h"
) -> bytes:
    secret = provider.unwrap_data_key(wrapped, binding=binding, request=REQUEST)
    view = secret.readonly_view()
    try:
        return bytes(view)
    finally:
        view.release()
        secret.close()


def test_one_root_call_serves_hundreds_of_envelopes() -> None:
    provider, kms, store = _setup()
    branch = provider.create_branch_key("tenant-a")
    assert branch.version is not None and branch.version.startswith("bk-")
    assert _kms_unwraps(kms) == 0
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(DEFAULT_PROVIDER_ID, "tenant-a"),
    )
    envelopes = [
        protector.seal(f"order {n}".encode(), context=CONTEXT) for n in range(500)
    ]
    for number, envelope in enumerate(envelopes):
        assert protector.open(envelope, context=CONTEXT) == f"order {number}".encode()
        assert protector.inspect(envelope).recipients == (branch,)
    assert _kms_unwraps(kms) == 1
    assert provider.root_calls == 1

    # Another process with the same store and root starts cold: one call.
    other = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "root")
    )
    reader = Protector(provider=other, policy=Policy(), primary_key=branch)
    for envelope in envelopes[:50]:
        reader.open(envelope, context=CONTEXT)
    assert _kms_unwraps(kms) == 2
    assert "cached_branch_keys=1" in repr(other)


def test_cache_entries_expire_and_are_overwritten() -> None:
    clock = Clock()
    provider, kms, _ = _setup(cache_ttl=60, clock=clock)
    branch = provider.create_branch_key("tenant-a")
    _wrap(provider, branch)
    (entry,) = provider._cache.values()
    clock.now += 59
    _wrap(provider, branch)
    assert provider.root_calls == 1
    clock.now += 1
    _wrap(provider, branch)
    assert provider.root_calls == 2
    assert entry.material == bytearray(32)  # the expired material was wiped


def test_use_limits_and_lru_eviction() -> None:
    provider, _, _ = _setup(max_uses=3, max_cache_entries=2)
    branches = [provider.create_branch_key(f"tenant-{n}") for n in range(3)]
    for _ in range(3):
        _wrap(provider, branches[0])
    assert provider.root_calls == 1
    _wrap(provider, branches[0])  # fourth use: refetched
    assert provider.root_calls == 2

    first = provider._cache[(branches[0].key_id, str(branches[0].version))]
    _wrap(provider, branches[1])
    _wrap(provider, branches[2])  # evicts the least recently used (branch 0)
    assert (branches[0].key_id, str(branches[0].version)) not in provider._cache
    assert first.material == bytearray(32)
    assert provider.root_calls == 4
    provider.clear_cache()
    assert provider._cache == {}


def test_concurrent_misses_share_one_root_call(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, kms, _ = _setup()
    branch = provider.create_branch_key("tenant-a")
    real = kms.unwrap_data_key

    def slow(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.05)
        return real(*args, **kwargs)

    monkeypatch.setattr(kms, "unwrap_data_key", slow)
    start = threading.Barrier(16)

    def work(_: int) -> bytes:
        start.wait()
        return _unwrap(provider, _wrap(provider, branch))

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(work, range(16)))
    assert results == [bytes(range(32))] * 16
    assert provider.root_calls == 1
    assert provider._fetching == {}


def test_rotation_keeps_old_versions_readable() -> None:
    provider, _, store = _setup()
    first = provider.create_branch_key("tenant-a")
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=KeyRef(DEFAULT_PROVIDER_ID, "tenant-a"),
    )
    envelope = protector.seal(b"ledger", context=CONTEXT)
    second = provider.create_branch_key("tenant-a")
    assert first != second
    active = store.active("tenant-a")
    assert active is not None and active.version == second.version
    assert protector.inspect(protector.seal(b"", context=CONTEXT)).recipients == (
        second,
    )
    assert protector.open(envelope, context=CONTEXT) == b"ledger"
    moved = protector.rewrap(
        envelope, destination_key=KeyRef(DEFAULT_PROVIDER_ID, "tenant-a")
    )
    assert protector.inspect(moved).recipients == (second,)
    assert protector.open(moved, context=CONTEXT) == b"ledger"


def test_the_conformance_kit_passes() -> None:
    provider, _, _ = _setup()
    branch = provider.create_branch_key("conformance")
    assert verify_provider(provider, branch) == CHECKS


def test_binding_tampering_and_refusals() -> None:
    provider, _, _ = _setup()
    branch = provider.create_branch_key("tenant-a")
    wrapped = _wrap(provider, branch)
    assert wrapped.wrapping_algorithm == WRAPPING_ALGORITHM
    assert len(wrapped.opaque_bytes) == 16 + 12 + 32 + 16
    assert _unwrap(provider, wrapped) == bytes(range(32))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, wrapped, binding=b"another header")
    for position in (0, 16, 28, len(wrapped.opaque_bytes) - 1):
        altered = bytearray(wrapped.opaque_bytes)
        altered[position] ^= 0x01
        with pytest.raises(AuthenticationError):
            _unwrap(provider, replace(wrapped, opaque_bytes=bytes(altered)))
    with pytest.raises(AuthenticationError):
        _unwrap(provider, replace(wrapped, opaque_bytes=wrapped.opaque_bytes[:28]))
    other = provider.create_branch_key("tenant-b")
    with pytest.raises(AuthenticationError):  # another branch's key
        _unwrap(
            provider, replace(wrapped, key_id="tenant-b", version=str(other.version))
        )
    for candidate, code in (
        (replace(wrapped, provider_id="example.other"), ErrorCode.KEY_NOT_FOUND),
        (
            replace(wrapped, wrapping_algorithm="other"),
            ErrorCode.CAPABILITY_UNSUPPORTED,
        ),
        (replace(wrapped, version="bk-missing"), ErrorCode.KEY_NOT_FOUND),
    ):
        with pytest.raises(ProviderError) as captured:
            _unwrap(provider, candidate)
        assert captured.value.code is code
    for key in (
        KeyRef("example.other", "tenant-a"),
        KeyRef(DEFAULT_PROVIDER_ID, "missing"),
        KeyRef(DEFAULT_PROVIDER_ID, "tenant-a", "bk-missing"),
    ):
        with pytest.raises(ProviderError) as captured:
            provider.describe_key(key, request=REQUEST)
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    for key in (
        KeyRef("example.other", "tenant-a", "v"),
        KeyRef(DEFAULT_PROVIDER_ID, "tenant-a"),
    ):
        with pytest.raises(ProviderError):
            _wrap(provider, key)
    described = provider.describe_key(branch, request=REQUEST)
    assert described.capabilities == {KeyCapability.WRAP, KeyCapability.UNWRAP}


class SwappingStore(InMemoryBranchKeyStore):
    """A tampered store that answers with another branch's record."""

    def __init__(
        self, inner: InMemoryBranchKeyStore, swap: dict[str, BranchKeyRecord]
    ) -> None:
        super().__init__()
        self.inner = inner
        self.swap = swap

    def get(self, branch_id: str, version: str) -> BranchKeyRecord | None:
        return self.swap.get(branch_id) or self.inner.get(branch_id, version)

    def active(self, branch_id: str) -> BranchKeyRecord | None:
        return self.swap.get(branch_id) or self.inner.active(branch_id)


def test_tampered_stores_cannot_substitute_branch_keys() -> None:
    provider, kms, store = _setup()
    a = provider.create_branch_key("tenant-a")
    b = provider.create_branch_key("tenant-b")
    record_b = store.get("tenant-b", str(b.version))
    assert record_b is not None
    # A record relabelled as tenant-a still carries tenant-b's root binding.
    relabelled = BranchKeyRecord(
        "tenant-a", str(a.version), record_b.wrapped, record_b.created_at
    )
    tampered = HierarchicalKeyProvider(
        store=SwappingStore(store, {"tenant-a": relabelled}),
        root=kms,
        root_key=KeyRef("test.kms", "root"),
    )
    with pytest.raises(AuthenticationError):
        _wrap(tampered, a)
    # A record for a different branch than asked for is not accepted at all.
    mismatched = HierarchicalKeyProvider(
        store=SwappingStore(store, {"tenant-a": record_b}),
        root=kms,
        root_key=KeyRef("test.kms", "root"),
    )
    for action in (
        lambda: _wrap(mismatched, a),
        lambda: mismatched.describe_key(
            KeyRef(DEFAULT_PROVIDER_ID, "tenant-a"), request=REQUEST
        ),
    ):
        with pytest.raises(ProviderError) as captured:
            action()
        assert captured.value.code is ErrorCode.KEY_NOT_FOUND
    assert tampered._fetching == {}


def test_root_failures_and_capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, kms, _ = _setup()
    branch = provider.create_branch_key("tenant-a")
    monkeypatch.setattr(kms, "unwrap_data_key", lambda *a, **k: SecretBytes(bytes(16)))
    with pytest.raises(AuthenticationError):
        _wrap(provider, branch)
    assert provider._fetching == {} and provider._cache == {}

    sealing_only = FakeKeyProvider("test.kms")
    sealing_only.add_key("root", capabilities=frozenset({KeyCapability.UNWRAP}))
    limited = HierarchicalKeyProvider(
        store=InMemoryBranchKeyStore(),
        root=sealing_only,
        root_key=KeyRef("test.kms", "root"),
    )
    with pytest.raises(ProviderError) as captured:
        limited.create_branch_key("tenant-a")
    assert captured.value.code is ErrorCode.CAPABILITY_UNSUPPORTED
    health = provider.health_check(request=REQUEST)
    assert health.status is ProviderHealthStatus.HEALTHY
    assert health.provider_id == DEFAULT_PROVIDER_ID


def test_records_serialize_for_persistent_stores() -> None:
    provider, _, store = _setup()
    branch = provider.create_branch_key("tenant-a")
    record = store.get("tenant-a", str(branch.version))
    assert record is not None
    text = record.to_json()
    assert BranchKeyRecord.from_json(text) == record
    assert '"opaque"' in text and "bk-" in text
    with pytest.raises(ValueError):
        store.put(record, active=True)  # versions are immutable
    # A version can be staged without becoming active.
    staged = BranchKeyRecord("tenant-a", "bk-staged", record.wrapped, record.created_at)
    store.put(staged, active=False)
    assert store.get("tenant-a", "bk-staged") == staged
    active = store.active("tenant-a")
    assert active is not None and active.version == branch.version
    for bad in (
        "not json",
        "[]",
        text.replace("cs-branch-key/1", "cs-branch-key/2"),
        text.replace('"opaque": "', '"opaque": "!'),
        text.replace('"created_at": "', '"created_at": "x'),
        "x" * 300_000,
    ):
        with pytest.raises(ValueError):
            BranchKeyRecord.from_json(bad)
    with pytest.raises(TypeError):
        BranchKeyRecord.from_json(b"{}")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        BranchKeyRecord("tenant-a", "v", record.wrapped, datetime(2026, 1, 1))
    with pytest.raises(TypeError):
        BranchKeyRecord("tenant-a", "v", object(), datetime.now(UTC))  # type: ignore[arg-type]


def test_construction_is_validated() -> None:
    kms = FakeKeyProvider("test.kms")
    kms.add_key("root")
    store = InMemoryBranchKeyStore()
    root_key = KeyRef("test.kms", "root")
    base: dict[str, Any] = {"store": store, "root": kms, "root_key": root_key}
    for changes, error in (
        ({"store": object()}, TypeError),
        ({"root": object()}, TypeError),
        ({"root_key": KeyRef("example.other", "root")}, ValueError),
        ({"cache_ttl": 0}, ValueError),
        ({"cache_ttl": 3601}, ValueError),
        ({"cache_ttl": "60"}, ValueError),
        ({"max_cache_entries": 0}, ValueError),
        ({"max_cache_entries": True}, ValueError),
        ({"max_uses": 0}, ValueError),
        ({"max_uses": 1.5}, ValueError),
        ({"clock": 5}, TypeError),
        ({"provider_id": "Not Valid"}, ValueError),
    ):
        with pytest.raises(error):
            HierarchicalKeyProvider(**{**base, **changes})


@pytest.fixture(autouse=True)
def _no_leaked_threads() -> Iterator[None]:
    before = threading.active_count()
    yield
    assert threading.active_count() <= before + 1


def test_limits_and_guards_at_their_boundaries() -> None:
    """RFC-0031: construction bounds are inclusive and exact."""
    for options in (
        {"cache_ttl": 3600},
        {"cache_ttl": 0.001},
        {"max_cache_entries": 1},
        {"max_cache_entries": 65_536},
        {"max_uses": 1},
    ):
        _setup(**options)
    for options in (
        {"cache_ttl": 3600.001},
        {"cache_ttl": 0},
        {"max_cache_entries": 0},
        {"max_cache_entries": 65_537},
        {"max_uses": 0},
    ):
        with pytest.raises(ValueError):
            _setup(**options)

    # A full cache holds exactly max_cache_entries branch keys.
    provider, kms, store = _setup(max_cache_entries=2)
    keys = [provider.create_branch_key(name) for name in ("a", "b")]
    for key in keys:
        _unwrap(provider, _wrap(provider, key))
    before = _kms_unwraps(kms)
    for key in keys:
        _unwrap(provider, _wrap(provider, key))
    assert _kms_unwraps(kms) == before

    # Wrapping needs this provider's key and an exact version.
    for key in (
        KeyRef("test.other", "a", keys[0].version),
        KeyRef(provider.provider_id, "a"),
    ):
        with pytest.raises(ProviderError) as refused:
            _wrap(provider, key)
        assert refused.value.code is ErrorCode.KEY_NOT_FOUND

    # Record text is bounded before it is parsed.
    record = store.active("a")
    assert record is not None
    text = record.to_json()
    limit = hierarchical_module._MAX_RECORD_TEXT
    padded = text + " " * (limit - len(text))
    assert BranchKeyRecord.from_json(padded) == record
    with pytest.raises(ValueError):
        BranchKeyRecord.from_json(padded + " ")


# ---------------------------------------------------------------------------
# Blind review (RFC-0035): PROV-1 and PROV-5


def test_branch_keys_must_come_from_the_configured_root_key() -> None:
    """PROV-1: a co-tenant's record is refused before the root unwraps it."""
    kms = FakeKeyProvider("test.kms")
    kms.add_key("tenant-a-root")
    kms.add_key("tenant-b-root")
    store = InMemoryBranchKeyStore()
    provider_a = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "tenant-a-root")
    )
    provider_b = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "tenant-b-root")
    )
    provider_a.create_branch_key("tenant-a")
    # Tenant B writes an active record for tenant A, wrapped under B's root.
    planted = provider_b.create_branch_key("tenant-a")
    before = _kms_unwraps(kms)
    with pytest.raises(AuthenticationError):
        _wrap(provider_a, planted)
    sealer = Protector(
        provider=provider_a,
        policy=Policy(),
        primary_key=KeyRef(DEFAULT_PROVIDER_ID, "tenant-a"),
    )
    with pytest.raises(AuthenticationError):
        sealer.seal(b"tenant A data", context=CONTEXT)
    assert _kms_unwraps(kms) == before
    # B's own provider still uses what its own root wrapped.
    assert len(_unwrap(provider_b, _wrap(provider_b, planted))) == 32


class AliasingKms(FakeKeyProvider):
    """Resolves ``alias/root`` to the key ``root``, as key services do."""

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> Any:
        if key.key_id == "alias/root":
            key = KeyRef(key.provider_id, "root", key.version)
        return super().describe_key(key, request=request)


def test_a_root_key_named_by_alias_or_pinned_version() -> None:
    kms = AliasingKms("test.kms")
    kms.add_key("root")
    kms.add_key("other")
    store = InMemoryBranchKeyStore()
    aliased = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "alias/root")
    )
    branch = aliased.create_branch_key("tenant-a")
    # Wrapped under the resolved identifier, and accepted through the alias.
    assert _unwrap(aliased, _wrap(aliased, branch)) == bytes(range(32))
    foreign = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "other")
    ).create_branch_key("tenant-b")
    with pytest.raises(AuthenticationError):
        _wrap(aliased, foreign)
    # A pinned root version admits only records wrapped under that version.
    kms.add_key("root", "2")
    pinned = HierarchicalKeyProvider(
        store=store, root=kms, root_key=KeyRef("test.kms", "root", "2")
    )
    with pytest.raises(AuthenticationError):
        _wrap(pinned, branch)
    other_provider = HierarchicalKeyProvider(
        store=store,
        root=FakeKeyProvider("test.other"),
        root_key=KeyRef("test.other", "root"),
    )
    with pytest.raises(AuthenticationError):
        _wrap(other_provider, branch)


class HeldKms(FakeKeyProvider):
    """A root whose unwrap waits until released, to hold the cache gate."""

    def __init__(self) -> None:
        super().__init__("test.kms")
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: ProviderRequest
    ) -> Any:
        self.entered.set()
        self.release.wait(10)
        return super().unwrap_data_key(wrapped_key, binding=binding, request=request)


def test_a_waiter_keeps_to_its_own_deadline_and_cancellation() -> None:
    """PROV-5: one slow root call does not hold other operations past theirs."""
    kms = HeldKms()
    kms.add_key("root")
    provider = HierarchicalKeyProvider(
        store=InMemoryBranchKeyStore(), root=kms, root_key=KeyRef("test.kms", "root")
    )
    branch = provider.create_branch_key("tenant-a")
    wrapped = _wrap(provider, branch)
    provider.clear_cache()
    kms.release.clear()
    kms.entered.clear()
    holder = threading.Thread(target=lambda: _unwrap(provider, wrapped))
    holder.start()
    try:
        assert kms.entered.wait(10)
        soon = ProviderRequest(
            deadline=datetime.now(UTC) + timedelta(seconds=0.2),
            cancel=None,
            operation_id="op_waiter",
        )
        started = time.monotonic()
        with pytest.raises(ProviderError) as raised:
            provider.unwrap_data_key(wrapped, binding=b"h", request=soon)
        assert raised.value.code is ErrorCode.PROVIDER_TIMEOUT
        assert time.monotonic() - started < 2
        cancelled = ProviderRequest(
            deadline=None, cancel=lambda: True, operation_id="op_waiter"
        )
        with pytest.raises(OperationalError) as stopped:
            provider.unwrap_data_key(wrapped, binding=b"h", request=cancelled)
        assert stopped.value.code is ErrorCode.CANCELLED
    finally:
        kms.release.set()
        holder.join()
    assert _kms_unwraps(kms) == 2


class _EvictAfterInsert:
    """The provider's lock, letting "another thread" clear the cache at once.

    The first time a critical section leaves a branch key in the cache, the
    cache is cleared before the caller continues: the interleaving in which
    a concurrent eviction or ``clear_cache()`` overwrites the cached buffer
    between the release of the lock and the copy taken for the caller.
    """

    def __init__(self, provider: HierarchicalKeyProvider) -> None:
        self._inner = threading.Lock()
        self._provider = provider
        self.fired = False

    def __enter__(self) -> _EvictAfterInsert:
        self._inner.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self._inner.release()
        if not self.fired and self._provider._cache:
            self.fired = True
            self._provider.clear_cache()


def test_a_branch_key_is_copied_before_the_cache_shares_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex review of #204 (P1): the copy was taken after the lock.

    A wrap that lost the race used 32 zero bytes as its branch key, so its
    data key was wrapped under a publicly derivable key, and the real
    branch key could not open it.
    """
    provider, _, _ = _setup(max_cache_entries=1)
    branch = provider.create_branch_key("tenant-a")
    racing = _EvictAfterInsert(provider)
    monkeypatch.setattr(provider, "_lock", racing)
    wrapped = _wrap(provider, branch)
    assert racing.fired
    monkeypatch.setattr(provider, "_lock", threading.Lock())
    provider.clear_cache()
    assert _unwrap(provider, wrapped) == bytes(range(32))
