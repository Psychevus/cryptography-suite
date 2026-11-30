"""The provider conformance kit catches each contract violation."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fake_provider import BorrowedSecret, FakeKeyProvider

from cryptography_suite import ErrorCode, KeyRef, ProviderError
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    WrappedKey,
)
from cryptography_suite.providers.conformance import (
    CHECKS,
    ProviderConformanceError,
    verify_provider,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)


def _healthy() -> tuple[FakeKeyProvider, KeyRef]:
    provider = FakeKeyProvider()
    return provider, provider.add_key("k")


def test_reference_providers_conform() -> None:
    provider, key = _healthy()
    assert verify_provider(provider, KeyRef(provider.provider_id, "k")) == CHECKS
    hpke = HpkeRecipientProvider()
    hpke.add_identity("escrow", generate_private_key())
    assert verify_provider(hpke, KeyRef(hpke.provider_id, "escrow")) == CHECKS
    assert verify_provider(provider, key, missing_key=KeyRef("test.fake", "nope"))


class Broken(FakeKeyProvider):
    def __init__(self, fault: str) -> None:
        super().__init__()
        self.fault = fault
        self.add_key("k")

    def describe_key(self, key: KeyRef, *, request: Any) -> KeyDescription:
        if key.key_id != "k":
            if self.fault == "finds-anything":
                return super().describe_key(replace(key, key_id="k"), request=request)
            if self.fault == "wrong-code":
                raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE)
            if self.fault == "crashes":
                raise RuntimeError("bug")
        description = super().describe_key(key, request=request)
        if self.fault == "not-description":
            return "described"  # type: ignore[return-value]
        if self.fault == "foreign":
            return replace(
                description, key=replace(description.key, provider_id="test.other")
            )
        if self.fault == "disabled":
            return replace(description, state=ProviderKeyState.DISABLED)
        if self.fault == "wrap-only":
            return replace(description, capabilities=frozenset({KeyCapability.WRAP}))
        return description

    def wrap_data_key(
        self, data_key: Any, *, key: KeyRef, binding: bytes, request: Any
    ) -> WrappedKey:
        wrapped = super().wrap_data_key(
            data_key, key=key, binding=binding, request=request
        )
        if self.fault == "wrong-version":
            return replace(wrapped, version="2")
        if self.fault == "leaks":
            view = data_key.readonly_view()
            try:
                return replace(wrapped, opaque_bytes=wrapped.opaque_bytes + bytes(view))
            finally:
                view.release()
        return wrapped

    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: Any
    ) -> Any:
        if self.fault == "plain-bytes":
            return bytes(32)
        if self.fault == "wrong-key":
            return BorrowedSecret(bytes(32))
        if self.fault == "ignores-binding":
            binding = b"cryptography-suite/v4 conformance binding"
        return super().unwrap_data_key(wrapped_key, binding=binding, request=request)

    def health_check(self, *, request: Any) -> ProviderHealth:
        if self.fault == "foreign-health":
            return ProviderHealth(
                "test.other", ProviderHealthStatus.HEALTHY, datetime.now(UTC)
            )
        return super().health_check(request=request)


@pytest.mark.parametrize(
    ("fault", "check", "reason"),
    [
        ("not-description", CHECKS[0], "not a KeyDescription"),
        ("foreign", CHECKS[0], "foreign provider id"),
        ("disabled", CHECKS[0], "key not enabled"),
        ("wrap-only", CHECKS[0], "wrap and unwrap capabilities are required"),
        ("wrong-version", CHECKS[1], "wrapped key does not name the resolved version"),
        ("leaks", CHECKS[2], "data key is visible"),
        ("plain-bytes", CHECKS[3], "unwrap must return a SecretBuffer"),
        ("wrong-key", CHECKS[3], "wrong data key"),
        ("ignores-binding", CHECKS[4], "no error was raised"),
        ("finds-anything", CHECKS[7], "no error was raised"),
        ("wrong-code", CHECKS[7], "wrong error code"),
        ("crashes", CHECKS[7], "unexpected RuntimeError"),
        ("foreign-health", CHECKS[8], "health does not name this provider"),
    ],
)
def test_each_violation_is_reported(fault: str, check: str, reason: str) -> None:
    provider = Broken(fault)
    with pytest.raises(ProviderConformanceError) as captured:
        verify_provider(provider, KeyRef(provider.provider_id, "k"))
    assert (captured.value.check, captured.value.reason) == (check, reason)
    assert str(captured.value) == f"{check}: {reason}"


class Deterministic(FakeKeyProvider):
    """Wraps with a fixed nonce: unwrap works, but wraps repeat."""

    def wrap_data_key(
        self, data_key: Any, *, key: KeyRef, binding: bytes, request: Any
    ) -> WrappedKey:
        wrapped = super().wrap_data_key(
            data_key, key=key, binding=binding, request=request
        )
        assert key.version is not None
        nonce = bytes(12)
        view = data_key.readonly_view()
        try:
            sealed = AESGCM(self._kek(key.key_id, key.version)).encrypt(
                nonce, bytes(view), hashlib.sha256(binding).digest()
            )
        finally:
            view.release()
        return replace(wrapped, opaque_bytes=nonce + sealed)


def test_deterministic_wrapping_is_reported() -> None:
    provider = Deterministic()
    provider.add_key("k")
    with pytest.raises(ProviderConformanceError) as captured:
        verify_provider(provider, KeyRef(provider.provider_id, "k"))
    assert captured.value.check == CHECKS[6]


class TamperAsProviderError(FakeKeyProvider):
    def unwrap_data_key(
        self, wrapped_key: WrappedKey, *, binding: bytes, request: Any
    ) -> Any:
        try:
            return super().unwrap_data_key(
                wrapped_key, binding=binding, request=request
            )
        except Exception:
            if binding.endswith(b"(other)"):
                raise
            raise ProviderError(ErrorCode.PROVIDER_UNAVAILABLE) from None


def test_tampering_must_fail_authentication() -> None:
    provider = TamperAsProviderError()
    provider.add_key("k")
    with pytest.raises(ProviderConformanceError) as captured:
        verify_provider(provider, KeyRef(provider.provider_id, "k"))
    assert (captured.value.check, captured.value.reason) == (
        CHECKS[5],
        "unexpected ProviderError",
    )


def test_arguments_are_validated() -> None:
    provider, key = _healthy()
    with pytest.raises(TypeError):
        verify_provider(object(), key)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_provider(provider, "k")  # type: ignore[arg-type]
