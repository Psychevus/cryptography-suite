"""Strict validation of every CLI input file (RFC-0009, RFC-0015)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from cryptography_suite import Policy
from cryptography_suite.cli.config import (
    UsageError,
    load_context,
    load_policy,
    load_provider_config,
    parse_json,
    read_bounded,
    read_secret,
)
from cryptography_suite.providers.hpke import generate_private_key, public_key_text

PUBLIC = public_key_text(generate_private_key().public_key())


def _write(tmp_path: Path, document: object, name: str = "input.json") -> str:
    path = tmp_path / name
    path.write_text(
        document if isinstance(document, str) else json.dumps(document),
        encoding="utf-8",
    )
    return str(path)


def _config(**changes: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema_version": "cryptosuite-provider-config/1",
        "providers": [
            {
                "type": "hpke",
                "recipients": [{"key_id": "k", "public_key": PUBLIC}],
            }
        ],
        "keys": {"k": {"provider_id": "cryptography-suite.hpke", "key_id": "k"}},
        "primary_key": "k",
    }
    document.update(changes)
    return document


def test_bounded_reads_and_strict_json(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="could not be read"):
        read_bounded(str(tmp_path / "missing"), 10, "policy")
    with pytest.raises(UsageError, match="too large"):
        read_bounded(_write(tmp_path, "x" * 11), 10, "policy")
    for data in (b"\xff", b"{", b'{"a":1,"a":2}', b'{"a":1.5}', b'{"a":NaN}'):
        with pytest.raises(UsageError, match="not valid JSON"):
            parse_json(data, "config")
    assert parse_json(b'{"a":[1,"b"]}', "config") == {"a": [1, "b"]}


def test_policy_loading(tmp_path: Path) -> None:
    assert load_policy(None) == Policy()
    policy = Policy(max_recipients=2)
    assert load_policy(_write(tmp_path, policy.to_json().decode())) == policy
    with pytest.raises(UsageError, match="policy is invalid"):
        load_policy(_write(tmp_path, {"schema": "cs-policy/1"}))


def _context(values: object) -> dict[str, Any]:
    return {"schema_version": "cryptosuite-context/1", "values": values}


def test_context_files(tmp_path: Path) -> None:
    first = _write(tmp_path, _context({"tenant": "acme"}), "a.json")
    second = _write(tmp_path, _context({"blob": {"base64url": "AAEC_w"}}), "b.json")
    context = load_context([first, second])
    assert dict(context) == {"tenant": "acme", "blob": b"\x00\x01\x02\xff"}
    with pytest.raises(UsageError, match="at least one"):
        load_context([])
    with pytest.raises(UsageError, match="unique"):
        load_context([first, first])


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"schema_version": "cryptosuite-context/1"},
        {"schema_version": "cryptosuite-context/2", "values": {}},
        _context([]),
        _context({"n": 1}),
        _context({"b": {"base64url": 7}}),
        _context({"b": {"base64url": "é"}}),
        _context({"b": {"base64url": "A"}}),
        _context({"b": {"base64url": "AAB"}}),
        _context({"b": {"base64": "AAEC"}}),
        _context({"": "empty key"}),
    ],
)
def test_invalid_context_files(tmp_path: Path, document: object) -> None:
    with pytest.raises(UsageError):
        load_context([_write(tmp_path, document)])


def test_secrets_are_bounded() -> None:
    assert read_secret(io.BytesIO(b"pem")) == b"pem"

    class Broken(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            raise OSError("device: /dev/secret")

    with pytest.raises(UsageError, match="could not be read"):
        read_secret(Broken())


def test_provider_configuration_round_trip(tmp_path: Path) -> None:
    config = load_provider_config(
        _write(
            tmp_path,
            _config(
                providers=[
                    {
                        "type": "hpke",
                        "provider_id": "example.escrow",
                        "recipients": [{"key_id": "k", "public_key": PUBLIC}],
                        "identity": {"key_id": "k"},
                    }
                ],
                keys={
                    "k": {"provider_id": "example.escrow", "key_id": "k"},
                    "pinned": {
                        "provider_id": "example.escrow",
                        "key_id": "k2",
                        "version": "x25519-abc",
                    },
                },
                additional_keys=["pinned"],
            ),
        )
    )
    assert config.needs_secret
    assert config.primary_key.key_id == "k"
    assert config.additional_keys[0].version == "x25519-abc"
    (provider,) = config.build(secret=None, password=lambda: b"")
    assert provider.provider_id == "example.escrow"
    assert not load_provider_config(
        _write(tmp_path, _config(), "plain.json")
    ).needs_secret
    with pytest.raises(UsageError, match="required"):
        load_provider_config(None)


@pytest.mark.parametrize(
    "changes",
    [
        {"schema_version": "cryptosuite-provider-config/2"},
        {"providers": []},
        {"providers": {"type": "hpke"}},
        {"providers": ["hpke"]},
        {"providers": [{"type": "aws-kms"}]},
        {"providers": [{"type": "hpke", "extra": True}]},
        {"providers": [{"type": "hpke", "provider_id": "Not Valid"}]},
        {"providers": [{"type": "hpke", "provider_id": 7}]},
        {"providers": [{"type": "hpke", "recipients": {}}]},
        {"providers": [{"type": "hpke", "recipients": [{"key_id": "k"}]}]},
        {
            "providers": [
                {"type": "hpke", "recipients": [{"key_id": "k", "public_key": "x"}]}
            ]
        },
        {"providers": [{"type": "hpke", "identity": {"key_id": ""}}]},
        {
            "providers": [
                {"type": "hpke", "identity": {"key_id": "a"}},
                {
                    "type": "hpke",
                    "provider_id": "example.b",
                    "identity": {"key_id": "b"},
                },
            ]
        },
        {"keys": {}},
        {"keys": []},
        {"keys": {"k": {"provider_id": "../bad", "key_id": "k"}}},
        {"keys": {"k": {"key_id": "k"}}},
        {"primary_key": "missing"},
        {"primary_key": 7},
        {"additional_keys": "k"},
        {"additional_keys": ["missing"]},
        {"unexpected": True},
    ],
)
def test_invalid_provider_configurations(
    tmp_path: Path, changes: dict[str, Any]
) -> None:
    with pytest.raises(UsageError):
        load_provider_config(_write(tmp_path, _config(**changes)))
