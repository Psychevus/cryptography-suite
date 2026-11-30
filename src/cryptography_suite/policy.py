"""Immutable, validated security policy (RFC-0007).

A :class:`Policy` is a frozen value whose canonical JSON serialization
determines its identifier::

    policy_id = "cs-policy-v1:" + base64url(SHA-256(canonical_json))

The identifier, not the policy, is written into every envelope. Policies are
composed only by :meth:`Policy.restrict`, which can never widen authority:
allowlists intersect, maxima take the minimum, and requirements accumulate.
Importing this module reads no environment and performs no I/O.

:meth:`Policy.fips` (RFC-0027) restricts recipients to FIPS-approved
wrapping algorithms and requires a pyca/cryptography backend running in FIPS
mode. Fields added after the first release are written to the canonical
document only when they differ from their defaults, so existing policy
documents and identifiers are unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, fields, replace
from datetime import UTC, datetime
from typing import Any, Final, NoReturn

from cryptography.hazmat.backends.openssl.backend import backend as _backend

from ._internal import limits as hard
from ._internal.validation import validate_provider_id

SCHEMA: Final = "cs-policy/1"
POLICY_ID_PREFIX: Final = "cs-policy-v1:"
PROFILES: Final = frozenset(
    {"custom", "development", "enterprise", "fips", "migration"}
)
#: Wrapping algorithms whose primitives are all FIPS-approved: AES-GCM,
#: HKDF and HMAC with SHA-2, ECDH on P-384, ML-KEM (FIPS 203), and RSA-OAEP.
#: X25519-based recipients (including X-Wing), quorum shares, and Vault
#: Transit (whose key type the identifier does not reveal) are excluded.
FIPS_WRAPPING_ALGORITHMS: Final = frozenset(
    {
        "cs4-hpke-p384-hkdf-sha384-aes-256-gcm",
        "cs4-hpke-mlkem1024-p384-hkdf-sha384-aes-256-gcm",
        "cs4-hierarchical-hkdf-sha256-aes-256-gcm",
        "aws-kms-symmetric-default",
        "gcp-kms-google-symmetric-encryption",
        "gcp-kms-ml-kem-768-hpke-sha256-aes-256-gcm",
        "gcp-kms-ml-kem-1024-hpke-sha384-aes-256-gcm",
        "azure-keyvault-rsa-oaep-256-bound",
    }
)
_MAX_ALGORITHM_LENGTH: Final = 256
#: Fields added after 4.0's first policies; omitted from the canonical
#: document at their defaults so that earlier identifiers stay valid.
_OPTIONAL_DEFAULTS: Final[dict[str, object]] = {
    "approved_wrapping_algorithms": None,
    "require_fips_backend": False,
    "legacy_formats": frozenset(),
    "migration_deadline": None,
}
_LEGACY_FORMAT_RE: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


def fips_backend_active() -> bool:
    """Whether pyca/cryptography's OpenSSL backend runs in FIPS mode."""
    return bool(getattr(_backend, "_fips_enabled", False))


_INTEGER_BOUNDS: Final = {
    "max_context_bytes": (0, hard.MAX_CONTEXT_BYTES),
    "max_plaintext_bytes": (0, hard.MAX_ONE_SHOT_PLAINTEXT),
    "max_stream_bytes": (0, hard.MAX_STREAM_PLAINTEXT),
    "chunk_size": (hard.MIN_CHUNK_SIZE, hard.MAX_CHUNK_SIZE),
    "max_chunk_size": (hard.MIN_CHUNK_SIZE, hard.MAX_CHUNK_SIZE),
    "max_header_bytes": (256, hard.MAX_HEADER_BYTES),
    "max_recipients": (1, hard.MAX_RECIPIENTS),
    "max_recipient_entry_bytes": (64, hard.MAX_RECIPIENT_ENTRY_BYTES),
    "provider_timeout_ms": (1, hard.MAX_PROVIDER_TIMEOUT_MS),
    "provider_max_attempts": (1, hard.MAX_PROVIDER_ATTEMPTS),
}
_BOOLEAN_FIELDS: Final = (
    "record_creation_time",
    "audit_required",
    "allow_overwrite",
    "require_fips_backend",
)
_MAX_CONTEXT_KEY_LENGTH: Final = 256
_MAX_POLICY_DOCUMENT_BYTES: Final = 64 * 1024


@dataclass(frozen=True)
class Policy:
    """Frozen authority for envelope, provider, and resource decisions.

    ``allowed_provider_ids`` of ``None`` permits any explicitly constructed
    provider and is rejected for the ``enterprise`` profile. All byte limits
    are bounded by the hard ceilings of RFC-0005 and may only be lowered.
    """

    profile: str = "custom"
    allowed_provider_ids: frozenset[str] | None = None
    required_context_keys: frozenset[str] = frozenset()
    max_context_bytes: int = 64 * hard.KIB
    max_plaintext_bytes: int = 16 * hard.MIB
    max_stream_bytes: int = 100 * hard.GIB
    chunk_size: int = 64 * hard.KIB
    max_chunk_size: int = 1 * hard.MIB
    max_header_bytes: int = 64 * hard.KIB
    max_recipients: int = 4
    max_recipient_entry_bytes: int = 16 * hard.KIB
    record_creation_time: bool = False
    audit_required: bool = False
    allow_overwrite: bool = False
    provider_timeout_ms: int = 30_000
    provider_max_attempts: int = 3
    approved_wrapping_algorithms: frozenset[str] | None = None
    require_fips_backend: bool = False
    legacy_formats: frozenset[str] = frozenset()
    migration_deadline: datetime | None = None
    policy_id: str = field(init=False, compare=False)

    def __post_init__(self) -> None:
        if type(self.profile) is not str or self.profile not in PROFILES:
            raise ValueError(
                "profile must be custom, development, enterprise, fips, or migration"
            )
        legacy = self.legacy_formats
        if isinstance(legacy, str | bytes) or not isinstance(legacy, Iterable):
            raise TypeError("legacy_formats must be an iterable of format names")
        legacy = frozenset(legacy)
        for name in legacy:
            if type(name) is not str or _LEGACY_FORMAT_RE.fullmatch(name) is None:
                raise ValueError("legacy format names must be bounded tokens")
        object.__setattr__(self, "legacy_formats", legacy)
        deadline = self.migration_deadline
        if deadline is not None:
            if not isinstance(deadline, datetime) or deadline.utcoffset() is None:
                raise TypeError("migration_deadline must be a timezone-aware datetime")
            object.__setattr__(self, "migration_deadline", deadline.astimezone(UTC))
        if bool(legacy) != (deadline is not None):
            raise ValueError("legacy formats and a migration deadline go together")
        if self.profile == "migration" and not legacy:
            raise ValueError("migration policies name their legacy formats")
        algorithms = self.approved_wrapping_algorithms
        if algorithms is not None:
            if isinstance(algorithms, str | bytes) or not isinstance(
                algorithms, Iterable
            ):
                raise TypeError("approved_wrapping_algorithms must be an iterable")
            algorithms = frozenset(algorithms)
            if not algorithms:
                raise ValueError("approved_wrapping_algorithms must not be empty")
            for algorithm in algorithms:
                if (
                    type(algorithm) is not str
                    or not 1 <= len(algorithm) <= _MAX_ALGORITHM_LENGTH
                    or not algorithm.isprintable()
                ):
                    raise ValueError("wrapping algorithms must be bounded text")
            object.__setattr__(self, "approved_wrapping_algorithms", algorithms)
        allowed = self.allowed_provider_ids
        if allowed is not None:
            if isinstance(allowed, str | bytes) or not isinstance(allowed, Iterable):
                raise TypeError("allowed_provider_ids must be an iterable of ids")
            normalized = frozenset(allowed)
            for provider_id in normalized:
                validate_provider_id(provider_id)
            object.__setattr__(self, "allowed_provider_ids", normalized)
        required = self.required_context_keys
        if isinstance(required, str | bytes) or not isinstance(required, Iterable):
            raise TypeError("required_context_keys must be an iterable of keys")
        required = frozenset(required)
        for key in required:
            if type(key) is not str or not 1 <= len(key) <= _MAX_CONTEXT_KEY_LENGTH:
                raise ValueError("required context keys must be bounded strings")
        object.__setattr__(self, "required_context_keys", required)
        for name, (minimum, maximum) in _INTEGER_BOUNDS.items():
            value = getattr(self, name)
            if type(value) is not int:
                raise TypeError(f"{name} must be an integer")
            if not minimum <= value <= maximum:
                raise ValueError(f"{name} is outside its hard bounds")
        for name in _BOOLEAN_FIELDS:
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be a bool")
        if self.chunk_size > self.max_chunk_size:
            raise ValueError("chunk_size must not exceed max_chunk_size")
        if self.profile == "enterprise":
            if not self.allowed_provider_ids:
                raise ValueError(
                    "enterprise policies require an explicit provider list"
                )
            if not self.audit_required:
                raise ValueError("enterprise policies require audit")
        if self.profile == "fips":
            if (
                not self.allowed_provider_ids
                or not self.audit_required
                or not self.require_fips_backend
                or self.approved_wrapping_algorithms is None
                or not self.approved_wrapping_algorithms <= FIPS_WRAPPING_ALGORITHMS
            ):
                raise ValueError(
                    "fips policies require providers, audit, a FIPS backend, "
                    "and only FIPS-approved wrapping algorithms"
                )
        object.__setattr__(self, "policy_id", self._derive_id())

    # ------------------------------------------------------------------
    # Built-in profiles

    @classmethod
    def enterprise(cls, *, approved_providers: Iterable[str]) -> Policy:
        """Provider-only, audited, RFC-0005 enterprise quotas, no overwrite."""
        if isinstance(approved_providers, str | bytes):
            raise TypeError("approved_providers must be an iterable of ids")
        return cls(
            profile="enterprise",
            allowed_provider_ids=frozenset(approved_providers),
            audit_required=True,
        )

    @classmethod
    def fips(
        cls,
        *,
        approved_providers: Iterable[str],
        approved_wrapping_algorithms: Iterable[str] = FIPS_WRAPPING_ALGORITHMS,
    ) -> Policy:
        """The enterprise profile restricted to FIPS-approved algorithms.

        Recipients must use a wrapping algorithm from
        ``approved_wrapping_algorithms`` (a subset of
        :data:`FIPS_WRAPPING_ALGORITHMS`), and a ``Protector`` refuses to run
        unless the backend is in FIPS mode. This restricts algorithms; it does
        not by itself make a product FIPS 140-3 validated.
        """
        if isinstance(approved_providers, str | bytes):
            raise TypeError("approved_providers must be an iterable of ids")
        return cls(
            profile="fips",
            allowed_provider_ids=frozenset(approved_providers),
            audit_required=True,
            approved_wrapping_algorithms=frozenset(approved_wrapping_algorithms),
            require_fips_backend=True,
        )

    @classmethod
    def development(cls) -> Policy:
        """Any explicit provider, lower limits, never labeled production."""
        return cls(
            profile="development",
            max_plaintext_bytes=16 * hard.MIB,
            max_stream_bytes=4 * hard.GIB,
            provider_timeout_ms=10_000,
            provider_max_attempts=2,
        )

    @classmethod
    def migration(
        cls,
        *,
        deadline: datetime,
        legacy_formats: Iterable[str],
        base: Policy | None = None,
    ) -> Policy:
        """Permit migrating the named legacy formats until ``deadline`` (RFC-0008).

        Legacy input is never accepted by default or by format detection:
        each format is named, and the permission ends at a fixed UTC instant
        that no environment setting can extend. The permission is added to
        ``base`` (default ``Policy()``), such as a production policy; a
        ``custom`` base becomes the ``migration`` profile, and an enterprise
        or FIPS base keeps its profile. :meth:`restrict` never adds legacy
        permission, so restricting by a policy without it removes it.
        """
        if isinstance(legacy_formats, str | bytes):
            raise TypeError("legacy_formats must be an iterable of format names")
        if base is None:
            base = cls()
        elif not isinstance(base, Policy):
            raise TypeError("base must be a Policy")
        return replace(
            base,
            profile="migration" if base.profile == "custom" else base.profile,
            legacy_formats=frozenset(legacy_formats),
            migration_deadline=deadline,
        )

    # ------------------------------------------------------------------
    # Composition and serialization

    def restrict(self, overlay: Policy) -> Policy:
        """Return the intersection of ``self`` and ``overlay``.

        The result is never more permissive than either input. An empty
        provider intersection is rejected rather than silently denying all.
        """
        if not isinstance(overlay, Policy):
            raise TypeError("overlay must be a Policy")
        if self.allowed_provider_ids is None:
            allowed = overlay.allowed_provider_ids
        elif overlay.allowed_provider_ids is None:
            allowed = self.allowed_provider_ids
        else:
            allowed = self.allowed_provider_ids & overlay.allowed_provider_ids
            if not allowed:
                raise ValueError("restriction leaves no allowed provider")
        values: dict[str, Any] = {
            name: min(getattr(self, name), getattr(overlay, name))
            for name in _INTEGER_BOUNDS
            if name not in {"chunk_size", "provider_timeout_ms"}
        }
        values["provider_timeout_ms"] = min(
            self.provider_timeout_ms, overlay.provider_timeout_ms
        )
        values["chunk_size"] = min(
            self.chunk_size, overlay.chunk_size, values["max_chunk_size"]
        )
        if self.approved_wrapping_algorithms is None:
            algorithms = overlay.approved_wrapping_algorithms
        elif overlay.approved_wrapping_algorithms is None:
            algorithms = self.approved_wrapping_algorithms
        else:
            algorithms = (
                self.approved_wrapping_algorithms & overlay.approved_wrapping_algorithms
            )
            if not algorithms:
                raise ValueError("restriction leaves no approved wrapping algorithm")
        legacy = self.legacy_formats & overlay.legacy_formats
        deadlines = [
            moment
            for moment in (self.migration_deadline, overlay.migration_deadline)
            if moment is not None
        ]
        deadline = min(deadlines) if legacy else None
        profile = self.profile
        if "fips" in (self.profile, overlay.profile):
            profile = "fips"
        elif overlay.profile == "enterprise":
            profile = "enterprise"
        elif "migration" in (self.profile, overlay.profile) and legacy:
            profile = "migration"
        if profile == "migration" and not legacy:
            profile = "custom"
        return replace(
            self,
            profile=profile,
            allowed_provider_ids=allowed,
            approved_wrapping_algorithms=algorithms,
            require_fips_backend=self.require_fips_backend
            or overlay.require_fips_backend,
            required_context_keys=self.required_context_keys
            | overlay.required_context_keys,
            record_creation_time=self.record_creation_time
            and overlay.record_creation_time,
            audit_required=self.audit_required or overlay.audit_required,
            allow_overwrite=self.allow_overwrite and overlay.allow_overwrite,
            legacy_formats=legacy,
            migration_deadline=deadline,
            **values,
        )

    def permits_wrapping_algorithm(self, algorithm: str) -> bool:
        return (
            self.approved_wrapping_algorithms is None
            or algorithm in self.approved_wrapping_algorithms
        )

    def permits_legacy_format(self, name: str, *, now: datetime) -> bool:
        """Whether migrating ``name`` is permitted at ``now`` (RFC-0008)."""
        return (
            name in self.legacy_formats
            and self.migration_deadline is not None
            and now < self.migration_deadline
        )

    def permits_provider(self, provider_id: str) -> bool:
        return (
            self.allowed_provider_ids is None
            or provider_id in self.allowed_provider_ids
        )

    def to_json(self) -> bytes:
        """Return the canonical UTF-8 JSON document that defines the id."""
        document: dict[str, Any] = {"schema": SCHEMA}
        for item in fields(self):
            if item.name == "policy_id":
                continue
            value = getattr(self, item.name)
            if (
                item.name in _OPTIONAL_DEFAULTS
                and value == _OPTIONAL_DEFAULTS[item.name]
            ):
                continue
            if isinstance(value, frozenset):
                value = sorted(value)
            elif isinstance(value, datetime):
                value = value.isoformat()
            document[item.name] = value
        return json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes | str) -> Policy:
        """Parse a canonical policy document; unknown fields are rejected."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        if not isinstance(data, bytes) or len(data) > _MAX_POLICY_DOCUMENT_BYTES:
            raise ValueError("policy document is missing or too large")

        def reject_float(value: str) -> NoReturn:
            del value
            raise ValueError("policy documents must not contain floats")

        def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("policy document has duplicate fields")
                result[key] = value
            return result

        try:
            document = json.loads(
                data.decode("utf-8", "strict"),
                parse_float=reject_float,
                parse_constant=reject_float,
                object_pairs_hook=reject_duplicates,
            )
        except RecursionError:
            raise ValueError("policy document is nested too deeply") from None
        if not isinstance(document, dict) or document.get("schema") != SCHEMA:
            raise ValueError("unsupported policy schema")
        known = {item.name for item in fields(cls) if item.name != "policy_id"}
        unknown = set(document) - known - {"schema"}
        if unknown:
            raise ValueError("policy document has unknown fields")
        missing = known - set(document) - set(_OPTIONAL_DEFAULTS)
        if missing:
            raise ValueError("policy document is missing fields")
        arguments = {
            name: document.get(name, _OPTIONAL_DEFAULTS.get(name)) for name in known
        }
        for name in (
            "allowed_provider_ids",
            "required_context_keys",
            "approved_wrapping_algorithms",
            "legacy_formats",
        ):
            value = arguments[name]
            if value is None and name not in ("required_context_keys",):
                continue
            if isinstance(value, frozenset):
                continue
            if not isinstance(value, list):
                raise TypeError(f"{name} must be a list")
            arguments[name] = frozenset(value)
        deadline = arguments["migration_deadline"]
        if deadline is not None:
            if type(deadline) is not str:
                raise TypeError("migration_deadline must be an ISO 8601 string")
            arguments["migration_deadline"] = datetime.fromisoformat(deadline)
        return cls(**arguments)

    def _derive_id(self) -> str:
        digest = hashlib.sha256(self.to_json()).digest()
        encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return POLICY_ID_PREFIX + encoded


__all__ = ["FIPS_WRAPPING_ALGORITHMS", "Policy", "fips_backend_active"]
