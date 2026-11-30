"""Bounded, strictly validated CLI inputs (RFC-0009, RFC-0015).

Every file is read with a size bound, parsed as strict JSON (no duplicate
keys, no floats, no non-finite constants), and checked against an exact
schema with unknown fields rejected. Error messages name the input, never
its contents. Secrets arrive only through an inherited descriptor or stdin;
they are never read from a path, argv, or the environment.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Final, NoReturn

from ..context import EncryptionContext
from ..policy import Policy
from ..providers import KeyProvider, KeyRef
from ..providers.hpke import (
    DEFAULT_PROVIDER_ID,
    HpkeRecipientProvider,
    load_private_key_pem,
    load_public_key_text,
)

PROVIDER_CONFIG_SCHEMA: Final = "cryptosuite-provider-config/1"
CONTEXT_SCHEMA: Final = "cryptosuite-context/1"
MAX_CONFIG_BYTES: Final = 256 * 1024
MAX_CONTEXT_FILE_BYTES: Final = 1024 * 1024
MAX_JSON_DEPTH: Final = 32
MAX_SECRET_BYTES: Final = 16 * 1024
_ENCRYPTED_PEM_MARKER: Final = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"


class UsageError(Exception):
    """A usage or configuration error whose message never echoes input."""


def read_bounded(path: str, limit: int, what: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        raise UsageError(f"{what} could not be read") from None
    if len(data) > limit:
        raise UsageError(f"{what} is too large")
    return data


def _reject_number(value: str) -> NoReturn:
    del value
    raise ValueError("floating-point and non-finite numbers are not allowed")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _within_depth(text: str) -> bool:
    """Whether no array or object in ``text`` nests deeper than MAX_JSON_DEPTH.

    Counted before parsing, so the limit is the same everywhere: how deep
    ``json`` itself can go depends on the interpreter version and platform.
    """
    depth = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif char in "]}":
            depth -= 1
    return True


def parse_json(data: bytes, what: str) -> Any:
    try:
        text = data.decode("utf-8")
    except ValueError:
        raise UsageError(f"{what} is not valid JSON") from None
    if not _within_depth(text):
        raise UsageError(f"{what} nests more than {MAX_JSON_DEPTH} levels deep")
    try:
        return json.loads(
            text,
            parse_float=_reject_number,
            parse_constant=_reject_number,
            object_pairs_hook=_unique,
        )
    except ValueError:
        raise UsageError(f"{what} is not valid JSON") from None


def _object(
    value: object, what: str, required: set[str], optional: set[str]
) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= set(value) <= required | optional:
        raise UsageError(f"{what} does not match its schema")
    return value


def _text(value: object, what: str) -> str:
    if type(value) is not str or not value:
        raise UsageError(f"{what} must be a non-empty string")
    return value


# ---------------------------------------------------------------------------
# Policy


def load_policy(path: str | None) -> Policy:
    if path is None:
        return Policy()
    data = read_bounded(path, MAX_CONFIG_BYTES, "policy")
    try:
        return Policy.from_json(data)
    except (TypeError, ValueError):
        raise UsageError("policy is invalid") from None


# ---------------------------------------------------------------------------
# Context


def _context_value(value: object) -> str | bytes:
    if type(value) is str:
        return value
    encoded = _object(value, "context value", {"base64url"}, set())["base64url"]
    if type(encoded) is not str or not encoded.isascii():
        raise UsageError("context value is not canonical base64url")
    try:
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    except binascii.Error:
        raise UsageError("context value is not canonical base64url") from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != encoded:
        raise UsageError("context value is not canonical base64url")
    return decoded


def load_context(paths: Sequence[str]) -> EncryptionContext:
    """Merge ``cryptosuite-context/1`` files; a key may appear only once."""
    if not paths:
        raise UsageError("at least one --context-file is required")
    values: dict[str, str | bytes] = {}
    for path in paths:
        data = read_bounded(path, MAX_CONTEXT_FILE_BYTES, "context file")
        document = _object(
            parse_json(data, "context file"),
            "context file",
            {"schema_version", "values"},
            set(),
        )
        if document["schema_version"] != CONTEXT_SCHEMA or not isinstance(
            document["values"], dict
        ):
            raise UsageError("context file does not match its schema")
        for key, value in document["values"].items():
            if key in values:
                raise UsageError("context keys must be unique across files")
            values[key] = _context_value(value)
    try:
        return EncryptionContext(values)
    except (TypeError, ValueError):
        raise UsageError("context is invalid") from None


# ---------------------------------------------------------------------------
# Secrets


def read_secret(stream: BinaryIO) -> bytes:
    """Read a bounded secret from an already-open binary stream."""
    try:
        data = stream.read(MAX_SECRET_BYTES + 1)
    except OSError:
        raise UsageError("the secret could not be read") from None
    if not isinstance(data, bytes) or not data:
        raise UsageError("the secret is empty")
    if len(data) > MAX_SECRET_BYTES:
        raise UsageError("the secret is too large")
    return data


def open_secret_descriptor(descriptor: int) -> BinaryIO:
    if descriptor < 3:
        raise UsageError("--secret-fd must not be a standard stream")
    try:
        return os.fdopen(descriptor, "rb", closefd=True)
    except OSError:
        raise UsageError("the secret descriptor could not be opened") from None


# ---------------------------------------------------------------------------
# Provider configuration


@dataclass(frozen=True)
class _HpkeSpec:
    provider_id: str
    recipients: tuple[tuple[str, str], ...]
    identity_key_id: str | None


@dataclass(frozen=True)
class ProviderConfig:
    """A validated configuration; providers are built only on demand."""

    hpke: tuple[_HpkeSpec, ...]
    keys: Mapping[str, KeyRef]
    primary_key: KeyRef
    additional_keys: tuple[KeyRef, ...] = field(default=())

    @property
    def needs_secret(self) -> bool:
        return any(spec.identity_key_id is not None for spec in self.hpke)

    def key(self, name: str) -> KeyRef:
        return _lookup(self.keys, name)

    def build(
        self,
        *,
        secret: Callable[[], bytes] | None,
        password: Callable[[], bytes],
    ) -> tuple[KeyProvider, ...]:
        """Construct the providers; ``secret`` supplies an identity's PEM."""
        providers: list[KeyProvider] = []
        for spec in self.hpke:
            provider = HpkeRecipientProvider(provider_id=spec.provider_id)
            for key_id, public_key in spec.recipients:
                provider.add_recipient(key_id, load_public_key_text(public_key))
            if spec.identity_key_id is not None and secret is not None:
                pem = secret()
                provider.add_identity(
                    spec.identity_key_id,
                    _load_identity(
                        pem, password() if _ENCRYPTED_PEM_MARKER in pem else None
                    ),
                )
            providers.append(provider)
        return tuple(providers)


def _load_identity(pem: bytes, password: bytes | None) -> Any:
    try:
        return load_private_key_pem(pem, password=password)
    except ValueError:
        raise UsageError("the private key could not be loaded") from None


def _hpke_spec(raw: object) -> _HpkeSpec:
    entry = _object(
        raw,
        "hpke provider",
        {"type"},
        {"provider_id", "recipients", "identity"},
    )
    provider_id = _text(entry.get("provider_id", DEFAULT_PROVIDER_ID), "provider_id")
    try:
        HpkeRecipientProvider(provider_id=provider_id)
    except ValueError:
        raise UsageError("an hpke provider_id is invalid") from None
    recipients_raw = entry.get("recipients", [])
    if not isinstance(recipients_raw, list):
        raise UsageError("hpke recipients must be a list")
    recipients: list[tuple[str, str]] = []
    for item in recipients_raw:
        recipient = _object(item, "hpke recipient", {"key_id", "public_key"}, set())
        public_key = _text(recipient["public_key"], "public_key")
        try:
            load_public_key_text(public_key)
        except ValueError:
            raise UsageError("an hpke public key is invalid") from None
        key_id = _key_id(provider_id, recipient["key_id"])
        # A second entry would silently become the key sealed to, while a
        # reader of the file sees the first (RFC-0035 SYS-6).
        if any(existing == key_id for existing, _ in recipients):
            raise UsageError("an hpke key_id is listed twice")
        recipients.append((key_id, public_key))
    identity_key_id = None
    if "identity" in entry:
        identity = _object(entry["identity"], "hpke identity", {"key_id"}, set())
        identity_key_id = _key_id(provider_id, identity["key_id"])
    return _HpkeSpec(provider_id, tuple(recipients), identity_key_id)


def _key_id(provider_id: str, raw: object) -> str:
    key_id = _text(raw, "key_id")
    try:
        KeyRef(provider_id, key_id)
    except ValueError:
        raise UsageError("an hpke key_id is invalid") from None
    return key_id


def _key_ref(raw: object) -> KeyRef:
    entry = _object(raw, "key", {"provider_id", "key_id"}, {"version"})
    try:
        return KeyRef(entry["provider_id"], entry["key_id"], entry.get("version"))
    except (TypeError, ValueError):
        raise UsageError("a key reference is invalid") from None


def load_provider_config(path: str | None) -> ProviderConfig:
    if path is None:
        raise UsageError("--provider-config is required for this command")
    document = _object(
        parse_json(
            read_bounded(path, MAX_CONFIG_BYTES, "provider config"), "provider config"
        ),
        "provider config",
        {"schema_version", "providers", "keys", "primary_key"},
        {"additional_keys"},
    )
    if document["schema_version"] != PROVIDER_CONFIG_SCHEMA:
        raise UsageError("provider config has an unsupported schema version")
    providers = document["providers"]
    if not isinstance(providers, list) or not providers:
        raise UsageError("provider config must list at least one provider")
    hpke: list[_HpkeSpec] = []
    for raw in providers:
        kind = raw.get("type") if isinstance(raw, dict) else None
        if kind != "hpke":
            # Other provider types ship in their own distributions and are
            # never discovered or imported by name from a config file.
            raise UsageError("provider type is not available in this distribution")
        hpke.append(_hpke_spec(raw))
    if len({spec.provider_id for spec in hpke}) != len(hpke):
        raise UsageError("a provider_id is configured twice")
    if sum(spec.identity_key_id is not None for spec in hpke) > 1:
        raise UsageError("at most one identity can be supplied per invocation")
    keys_raw = document["keys"]
    if not isinstance(keys_raw, dict) or not keys_raw:
        raise UsageError("provider config must name at least one key")
    keys = {_text(name, "key name"): _key_ref(raw) for name, raw in keys_raw.items()}
    additional_raw = document.get("additional_keys", [])
    if not isinstance(additional_raw, list):
        raise UsageError("additional_keys must be a list of key names")
    return ProviderConfig(
        hpke=tuple(hpke),
        keys=keys,
        primary_key=_lookup(keys, document["primary_key"]),
        additional_keys=tuple(_lookup(keys, name) for name in additional_raw),
    )


def _lookup(keys: Mapping[str, KeyRef], name: object) -> KeyRef:
    try:
        return keys[_text(name, "key name")]
    except KeyError:
        raise UsageError("the named key is not in the provider configuration") from None


__all__ = [
    "CONTEXT_SCHEMA",
    "PROVIDER_CONFIG_SCHEMA",
    "ProviderConfig",
    "UsageError",
    "load_context",
    "load_policy",
    "load_provider_config",
    "open_secret_descriptor",
    "parse_json",
    "read_bounded",
    "read_secret",
]
