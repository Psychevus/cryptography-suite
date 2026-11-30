"""The stable ``cryptosuite`` command (RFC-0009) end to end."""

from __future__ import annotations

import io
import json
import os
import runpy
import sys
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import REPO_ROOT

from cryptography_suite import Policy
from cryptography_suite.cli import main as cli_main
from cryptography_suite.cli.main import _Cancellation, _signals, main
from cryptography_suite.errors import CryptographySuiteError, ErrorCode
from cryptography_suite.providers.hpke import (
    HpkeKem,
    PrivateKey,
    generate_private_key,
    post_quantum_available,
    private_key_pem,
    public_key_text,
)

SECRET = b"quarterly results - embargoed until 2027-01-15\n" * 50


def _pem(key: PrivateKey, password: bytes | None = None) -> bytes:
    return private_key_pem(key, password=password)


@dataclass
class Result:
    code: int
    out: str
    err: str

    @property
    def status(self) -> dict[str, Any]:
        value: dict[str, Any] = json.loads(self.out)
        return value


@dataclass
class Workspace:
    root: Path
    archive: PrivateKey
    successor: PrivateKey

    def path(self, name: str) -> str:
        return str(self.root / name)

    def write_json(self, name: str, document: object) -> str:
        path = self.root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return str(path)

    def config(self, identity: str | None = "archive", **changes: Any) -> str:
        provider: dict[str, Any] = {
            "type": "hpke",
            "recipients": [
                {
                    "key_id": "archive",
                    "public_key": public_key_text(self.archive.public_key()),
                },
                {
                    "key_id": "next",
                    "public_key": public_key_text(self.successor.public_key()),
                },
            ],
        }
        if identity is not None:
            provider["identity"] = {"key_id": identity}
        document: dict[str, Any] = {
            "schema_version": "cryptosuite-provider-config/1",
            "providers": [provider],
            "keys": {
                "archive": {
                    "provider_id": "cryptography-suite.hpke",
                    "key_id": "archive",
                },
                "next": {"provider_id": "cryptography-suite.hpke", "key_id": "next"},
            },
            "primary_key": "archive",
        }
        document.update(changes)
        return self.write_json(f"config-{identity}-{len(changes)}.json", document)

    def secret_fd(self, data: bytes) -> str:
        """An inherited read-only descriptor, as a parent process would pass."""
        self._secrets = getattr(self, "_secrets", 0) + 1
        path = self.root / f"secret-{self._secrets}"
        path.write_bytes(data)
        return str(os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0)))

    def run(
        self,
        *argv: str,
        stdin: bytes = b"",
        interactive: bool = False,
        prompt: Any = None,
    ) -> Result:
        out, err = io.StringIO(), io.StringIO()
        options: dict[str, Any] = {}
        if prompt is not None:
            options["prompt"] = prompt
        code = main(
            list(argv),
            stdin=io.BytesIO(stdin),
            stdout=out,
            stderr=err,
            interactive=interactive,
            **options,
        )
        return Result(code, out.getvalue(), err.getvalue())


@pytest.fixture
def ws(tmp_path: Path) -> Workspace:
    return _workspace(tmp_path, HpkeKem.X25519)


def _workspace(tmp_path: Path, kem: HpkeKem) -> Workspace:
    workspace = Workspace(
        tmp_path, generate_private_key(kem), generate_private_key(kem)
    )
    (tmp_path / "plain.txt").write_bytes(SECRET)
    workspace.write_json(
        "context.json",
        {"schema_version": "cryptosuite-context/1", "values": {"tenant": "acme"}},
    )
    workspace.write_json(
        "purpose.json",
        {
            "schema_version": "cryptosuite-context/1",
            "values": {"purpose": "board-pack", "salt": {"base64url": "AAEC"}},
        },
    )
    return workspace


def _encrypt(ws: Workspace, *extra: str, output: str = "sealed.cse") -> Result:
    return ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        *extra,
        "encrypt",
        "--input",
        ws.path("plain.txt"),
        "--output",
        ws.path(output),
        "--context-file",
        ws.path("context.json"),
        "--context-file",
        ws.path("purpose.json"),
    )


def _decrypt(
    ws: Workspace, source: str, output: str, *secret: str, config: str | None = None
) -> Result:
    return ws.run(
        "--output",
        "json",
        "--provider-config",
        config or ws.config(),
        "decrypt",
        "--input",
        source,
        "--output",
        ws.path(output),
        "--context-file",
        ws.path("context.json"),
        "--context-file",
        ws.path("purpose.json"),
        *(secret or ("--secret-fd", ws.secret_fd(_pem(ws.archive)))),
    )


def test_encrypt_inspect_decrypt_and_rewrap(ws: Workspace) -> None:
    sealed = _encrypt(ws)
    assert sealed.code == 0, sealed.err
    status = sealed.status
    assert list(status) == [
        "schema_version",
        "command",
        "status",
        "operation_id",
        "result",
        "warnings",
        "error",
    ]
    assert status["schema_version"] == "cryptosuite-status/1"
    assert status["command"] == "encrypt"
    assert status["result"]["metadata"]["recipients"][0]["key_id"] == "archive"
    assert "acme" not in sealed.out and str(ws.root) not in sealed.out

    inspected = ws.run("--output", "json", "inspect", "--input", ws.path("sealed.cse"))
    metadata = inspected.status["result"]["metadata"]
    assert metadata["authentication_status"] == "not_verified"
    assert metadata["plaintext_size"] == len(SECRET)

    opened = _decrypt(ws, ws.path("sealed.cse"), "opened.txt")
    assert opened.code == 0, opened.err
    assert (ws.root / "opened.txt").read_bytes() == SECRET
    assert opened.status["result"]["metadata"]["authentication_status"] == "verified"

    rewrapped = ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        "rewrap",
        "--input",
        ws.path("sealed.cse"),
        "--output",
        ws.path("rotated.cse"),
        "--destination-key",
        "next",
        "--secret-stdin",
        stdin=_pem(ws.archive),
    )
    assert rewrapped.code == 0, rewrapped.err
    recipients = rewrapped.status["result"]["metadata"]["recipients"]
    assert [item["key_id"] for item in recipients] == ["next"]
    reopened = _decrypt(
        ws,
        ws.path("rotated.cse"),
        "reopened.txt",
        "--secret-fd",
        ws.secret_fd(_pem(ws.successor)),
        config=ws.config(identity="next"),
    )
    assert reopened.code == 0, reopened.err
    assert (ws.root / "reopened.txt").read_bytes() == SECRET


def test_rewrap_names_the_recipient_to_replace(ws: Workspace) -> None:
    both = ws.config(additional_keys=["next"])
    sealed = ws.run(
        "--provider-config",
        both,
        "encrypt",
        "--input",
        ws.path("plain.txt"),
        "--output",
        ws.path("both.cse"),
        "--context-file",
        ws.path("context.json"),
        "--context-file",
        ws.path("purpose.json"),
    )
    assert sealed.code == 0, sealed.err

    def rewrap(source: str, output: str, *names: str) -> Result:
        return ws.run(
            "--output",
            "json",
            "--provider-config",
            both,
            "rewrap",
            "--input",
            ws.path(source),
            "--output",
            ws.path(output),
            *names,
            "--secret-stdin",
            stdin=_pem(ws.archive),
        )

    # "next" is already a recipient, so the named "archive" is removed.
    trimmed = rewrap(
        "both.cse",
        "trimmed.cse",
        "--destination-key",
        "next",
        "--replace-key",
        "archive",
    )
    assert trimmed.code == 0, trimmed.err
    recipients = trimmed.status["result"]["metadata"]["recipients"]
    assert [item["key_id"] for item in recipients] == ["next"]

    # A recipient the envelope does not have is refused.
    missing = rewrap(
        "trimmed.cse",
        "never.cse",
        "--destination-key",
        "archive",
        "--replace-key",
        "archive",
    )
    assert (missing.code, missing.status["error"]["code"]) == (6, "KEY_NOT_FOUND")
    assert not (ws.root / "never.cse").exists()

    # A name that is not in the configuration is a usage error.
    unknown = rewrap(
        "both.cse", "never.cse", "--destination-key", "next", "--replace-key", "nobody"
    )
    assert (unknown.code, unknown.status["error"]["code"]) == (2, "USAGE_INVALID")


def test_stdin_input_and_text_output(ws: Workspace) -> None:
    sealed = ws.run(
        "--provider-config",
        ws.config(),
        "--log-level",
        "info",
        "encrypt",
        "--input",
        "-",
        "--output",
        ws.path("piped.cse"),
        "--context-file",
        ws.path("context.json"),
        stdin=SECRET,
    )
    assert sealed.code == 0
    assert sealed.out.startswith("encrypt: ok\n  streaming envelope")
    assert "cryptosuite: info: encrypt started" in sealed.err
    assert "cryptosuite: info: encrypt finished" in sealed.err
    inspected = ws.run(
        "--quiet", "inspect", "--input", "-", stdin=(ws.root / "piped.cse").read_bytes()
    )
    assert (inspected.code, inspected.out) == (0, "")
    validated = ws.run(
        "--policy",
        ws.write_json("p.json", json.loads(_policy_json())),
        "policy",
        "validate",
    )
    assert validated.code == 0
    assert validated.out.startswith("policy validate: ok\n  policy_id:")


def _policy_json(**changes: Any) -> str:
    from cryptography_suite import Policy

    return Policy(**changes).to_json().decode()


def test_status_file_receives_the_final_status(ws: Workspace) -> None:
    status_path = ws.path("status.json")
    result = ws.run("--status-file", status_path, "doctor")
    assert result.code == 0
    status = json.loads(Path(status_path).read_text(encoding="utf-8"))
    assert status["command"] == "doctor"
    assert status["result"]["hpke_kems"] == [kem.value for kem in HpkeKem]
    assert status["result"]["fips_backend"] is False
    assert isinstance(status["result"]["filesystem"]["atomic_replacement"], bool)
    assert status["result"]["envelope_format"] == {
        "name": "cryptography-suite-envelope",
        "version": "4.0",
        "profiles": ["one-shot", "streaming"],
        "suites": ["CS4-AES256GCM-HKDF-SHA512-COMMIT"],
    }
    assert status["result"]["schemas"] == [
        "cryptosuite-context/1",
        "cryptosuite-provider-config/1",
        "cryptosuite-status/1",
        "cs-key-import-receipt/1",
        "cs-key-inventory/1",
        "cs-migration-receipt/1",
        "cs-policy/1",
    ]
    broken = ws.run("--status-file", str(ws.root), "doctor")
    assert broken.code == 8
    assert "status file could not be written" in broken.err


def test_doctor_validates_configuration_offline(ws: Workspace) -> None:
    result = ws.run(
        "--output",
        "json",
        "--policy",
        ws.write_json("p.json", json.loads(_policy_json())),
        "--provider-config",
        ws.config(),
        "doctor",
    )
    assert result.code == 0
    assert result.status["result"]["provider_config"] == "valid"
    assert result.status["result"]["policy_id"].startswith("cs-policy-v1:")


def test_provider_health_and_policy_validation(ws: Workspace) -> None:
    health = ws.run(
        "--output", "json", "--provider-config", ws.config(), "provider", "health"
    )
    assert health.code == 0
    assert health.status["command"] == "provider health"
    assert health.status["result"]["providers"][0]["status"] == "healthy"
    missing = ws.run("--output", "json", "policy", "validate")
    assert (missing.code, missing.status["error"]["code"]) == (2, "USAGE_INVALID")
    bad = ws.run(
        "--output",
        "json",
        "--policy",
        ws.write_json("bad.json", {}),
        "policy",
        "validate",
    )
    assert bad.code == 2


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--help"], "usage: cryptosuite"),
        (["--version"], "cryptosuite 4.0.0.dev0"),
        (["provider", "--help"], "health"),
    ],
)
def test_help_and_version(ws: Workspace, argv: list[str], expected: str) -> None:
    result = ws.run(*argv)
    assert result.code == 0
    assert expected in result.out


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["frobnicate"],
        ["--timeout", "abc", "doctor"],
        ["--timeout", "0", "doctor"],
        [
            "decrypt",
            "--input",
            "x",
            "--output",
            "y",
            "--context-file",
            "c",
            "--secret-fd",
            "x",
        ],
        ["--output", "yaml", "doctor"],
    ],
)
def test_argument_errors_exit_2_without_echoing_values(
    ws: Workspace, argv: list[str]
) -> None:
    result = ws.run(*argv)
    assert result.code == 2
    assert result.err == "cryptosuite: invalid arguments; see --help\n"


def test_errors_map_to_stable_exit_codes(ws: Workspace) -> None:
    assert _encrypt(ws).code == 0
    exists = _encrypt(ws)
    assert (exists.code, exists.status["error"]["code"]) == (8, "OUTPUT_EXISTS")
    assert exists.status["error"]["category"] == "operational"
    assert exists.status["result"] is None

    ws.write_json(
        "other.json",
        {"schema_version": "cryptosuite-context/1", "values": {"tenant": "evil"}},
    )
    wrong_context = ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        "decrypt",
        "--input",
        ws.path("sealed.cse"),
        "--output",
        ws.path("never.txt"),
        "--context-file",
        ws.path("other.json"),
        "--secret-fd",
        ws.secret_fd(_pem(ws.archive)),
    )
    assert (wrong_context.code, wrong_context.status["error"]["code"]) == (
        4,
        "CONTEXT_MISMATCH",
    )
    assert not (ws.root / "never.txt").exists()

    tampered = bytearray((ws.root / "sealed.cse").read_bytes())
    tampered[-3] ^= 1
    (ws.root / "tampered.cse").write_bytes(bytes(tampered))
    auth = _decrypt(ws, ws.path("tampered.cse"), "never2.txt")
    assert (auth.code, auth.status["error"]["code"]) == (4, "AUTHENTICATION_FAILED")
    assert not (ws.root / "never2.txt").exists()

    (ws.root / "garbage.cse").write_bytes(b"not an envelope at all")
    garbage = ws.run("--output", "json", "inspect", "--input", ws.path("garbage.cse"))
    assert (garbage.code, garbage.status["error"]["category"]) == (3, "envelope")

    stranger = _decrypt(
        ws,
        ws.path("sealed.cse"),
        "never3.txt",
        "--secret-fd",
        ws.secret_fd(_pem(generate_private_key())),
    )
    # The configured "archive" version is wrap-only; the stranger's key is a
    # different version, so nothing can unwrap.
    assert (stranger.code, stranger.status["error"]["category"]) == (6, "provider")

    denied = _encrypt(
        ws,
        "--policy",
        ws.write_json(
            "deny.json",
            json.loads(_policy_json(allowed_provider_ids=frozenset({"example.kms"}))),
        ),
        output="denied.cse",
    )
    assert (denied.code, denied.status["error"]["code"]) == (5, "POLICY_DENIED")

    missing = ws.run(
        "--output",
        "json",
        "inspect",
        "--input",
        ws.path("does-not-exist.cse"),
    )
    assert (missing.code, missing.status["error"]["code"]) == (8, "IO_FAILED")
    text = ws.run("inspect", "--input", ws.path("does-not-exist.cse"))
    assert text.err == "cryptosuite: An input or output operation failed. (IO_FAILED)\n"


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (("--output", "-"), "stdout cannot be committed"),
        (("--output", ".."), "output path is not allowed"),
    ],
)
def test_unsafe_outputs_are_refused(
    ws: Workspace, extra: tuple[str, str], message: str
) -> None:
    result = ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        "encrypt",
        "--input",
        ws.path("plain.txt"),
        *extra,
        "--context-file",
        ws.path("context.json"),
    )
    assert result.code == 2
    assert message in result.status["error"]["message"]


def test_secret_channels(ws: Workspace) -> None:
    assert _encrypt(ws).code == 0
    sealed = ws.path("sealed.cse")
    no_secret = _decrypt(ws, sealed, "a.txt", "--overwrite")
    assert no_secret.code == 2
    assert "--secret-fd or --secret-stdin" in no_secret.status["error"]["message"]

    stdin_conflict = ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        "decrypt",
        "--input",
        "-",
        "--output",
        ws.path("b.txt"),
        "--context-file",
        ws.path("context.json"),
        "--secret-stdin",
    )
    assert stdin_conflict.code == 2
    for descriptor, message in (
        ("1", "standard stream"),
        ("987654", "could not be opened"),
    ):
        result = _decrypt(ws, sealed, "c.txt", "--secret-fd", descriptor)
        assert result.code == 2
        assert message in result.status["error"]["message"]
    empty = _decrypt(ws, sealed, "d.txt", "--secret-fd", ws.secret_fd(b""))
    assert "empty" in empty.status["error"]["message"]
    huge = _decrypt(ws, sealed, "e.txt", "--secret-fd", ws.secret_fd(b"x" * 20000))
    assert "too large" in huge.status["error"]["message"]
    junk = _decrypt(ws, sealed, "f.txt", "--secret-fd", ws.secret_fd(b"junk"))
    assert "could not be loaded" in junk.status["error"]["message"]


def test_encrypted_private_keys_prompt_only_when_interactive(ws: Workspace) -> None:
    assert _encrypt(ws).code == 0
    pem = _pem(ws.archive, b"open sesame")
    arguments = (
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        "decrypt",
        "--input",
        ws.path("sealed.cse"),
        "--context-file",
        ws.path("context.json"),
        "--context-file",
        ws.path("purpose.json"),
    )
    prompts: list[str] = []

    def prompt(text: str) -> str:
        prompts.append(text)
        return "open sesame"

    ok = ws.run(
        *arguments,
        "--output",
        ws.path("ok.txt"),
        "--secret-fd",
        ws.secret_fd(pem),
        interactive=True,
        prompt=prompt,
    )
    assert ok.code == 0, ok.err
    assert prompts == ["Private key password: "]
    refused = ws.run(
        *arguments, "--output", ws.path("no.txt"), "--secret-fd", ws.secret_fd(pem)
    )
    assert refused.code == 2
    assert "prompting is disabled" in refused.status["error"]["message"]


def _legacy(ws: Workspace, legacy_format: str, kdf: str) -> tuple[str, bytes, bytes]:
    """A v3 file written by the v3 code itself, and its plaintext."""
    vectors = json.loads(
        (
            REPO_ROOT / "tests" / "vectors" / "legacy" / "v3-legacy-vectors.json"
        ).read_text(encoding="utf-8")
    )
    vector = next(
        item
        for item in vectors["vectors"]
        if (item["format"], item["kdf"], item["plaintext"])
        == (legacy_format, kdf, "short")
    )
    data = (
        bytes.fromhex(vector["file"])
        if "file" in vector
        else vector["encoded"].encode("ascii")
    )
    path = ws.root / f"legacy-{legacy_format}-{kdf}.bin"
    path.write_bytes(data)
    plaintext = bytes.fromhex(vectors["plaintexts"]["short"])
    return str(path), vectors["password"].encode(), plaintext


def _migration_policy(ws: Workspace, *formats: str, days: int = 30) -> str:
    policy = Policy.migration(
        deadline=datetime.now(UTC) + timedelta(days=days), legacy_formats=formats
    )
    return ws.write_json(
        f"migration-policy-{days}-{len(formats)}.json", json.loads(policy.to_json())
    )


def _migrate(
    ws: Workspace,
    source: str,
    legacy_format: str,
    password: bytes,
    *extra: str,
    policy: str | None,
    output: str = "migrated.cse",
    receipt: str = "receipt.json",
) -> Result:
    return ws.run(
        "--output",
        "json",
        "--provider-config",
        ws.config(),
        *(() if policy is None else ("--policy", policy)),
        "migrate",
        "--input",
        source,
        "--output",
        ws.path(output),
        "--context-file",
        ws.path("context.json"),
        "--context-file",
        ws.path("purpose.json"),
        "--legacy-format",
        legacy_format,
        "--receipt",
        ws.path(receipt),
        "--password-fd",
        ws.secret_fd(password + b"\n"),
        "--secret-fd",
        ws.secret_fd(_pem(ws.archive)),
        *extra,
    )


def test_migrate_needs_a_migration_policy(ws: Workspace) -> None:
    source, password, _ = _legacy(ws, "raw-aes", "scrypt")
    refused = _migrate(
        ws, source, "raw-aes", password, "--legacy-kdf", "scrypt", policy=None
    )
    assert (refused.code, refused.status["error"]["code"]) == (5, "LEGACY_DENIED")
    expired = _migrate(
        ws,
        source,
        "raw-aes",
        password,
        "--legacy-kdf",
        "scrypt",
        policy=_migration_policy(ws, "raw-aes", days=-1),
    )
    assert (expired.code, expired.status["error"]["code"]) == (5, "LEGACY_DENIED")
    other = _migrate(
        ws,
        source,
        "raw-aes",
        password,
        "--legacy-kdf",
        "scrypt",
        policy=_migration_policy(ws, "csf-v2"),
    )
    assert (other.code, other.status["error"]["code"]) == (5, "LEGACY_DENIED")
    assert not (ws.root / "receipt.json").exists()


def test_migrate_dry_run_then_execute(ws: Workspace) -> None:
    source, password, plaintext = _legacy(ws, "raw-aes", "scrypt")
    before = Path(source).read_bytes()
    policy = _migration_policy(ws, "raw-aes")

    dry = _migrate(
        ws, source, "raw-aes", password, "--legacy-kdf", "scrypt", policy=policy
    )
    assert dry.code == 0, dry.err
    receipt = dry.status["result"]["receipt"]
    assert receipt["dry_run"] is True and receipt["verification"] == "verified"
    assert receipt["plaintext_bytes"] == len(plaintext)
    assert not (ws.root / "migrated.cse").exists()
    assert json.loads((ws.root / "receipt.json").read_text(encoding="utf-8")) == receipt

    unconfirmed = _migrate(
        ws,
        source,
        "raw-aes",
        password,
        "--legacy-kdf",
        "scrypt",
        "--execute",
        policy=policy,
        receipt="receipt-2.json",
    )
    assert (unconfirmed.code, unconfirmed.status["error"]["code"]) == (
        5,
        "POLICY_DENIED",
    )

    done = _migrate(
        ws,
        source,
        "raw-aes",
        password,
        "--legacy-kdf",
        "scrypt",
        "--execute",
        "--backup-confirmed",
        policy=policy,
        receipt="receipt-3.json",
    )
    assert done.code == 0, done.err
    assert done.status["result"]["receipt"]["dry_run"] is False
    assert "the key derivation was declared by the caller" in " ".join(
        done.status["warnings"]
    )
    assert Path(source).read_bytes() == before  # the source is untouched
    opened = _decrypt(ws, ws.path("migrated.cse"), "opened.txt")
    assert opened.code == 0, opened.err
    assert (ws.root / "opened.txt").read_bytes() == plaintext


def test_migrate_refusals_leave_nothing_behind(ws: Workspace) -> None:
    source, password, _ = _legacy(ws, "raw-aes", "pbkdf2")
    policy = _migration_policy(ws, "raw-aes", "csf-v2")
    wrong = _migrate(
        ws,
        source,
        "raw-aes",
        b"not the password",
        "--legacy-kdf",
        "pbkdf2",
        "--execute",
        "--backup-confirmed",
        policy=policy,
    )
    assert (wrong.code, wrong.status["error"]["code"]) == (4, "AUTHENTICATION_FAILED")
    undeclared = _migrate(ws, source, "raw-aes", password, policy=policy)
    assert (undeclared.code, undeclared.status["error"]["code"]) == (2, "USAGE_INVALID")
    misnamed = _migrate(
        ws, source, "csf-v2", password, "--execute", "--backup-confirmed", policy=policy
    )
    assert (misnamed.code, misnamed.status["error"]["code"]) == (3, "FORMAT_INVALID")
    unsafe = _migrate(
        ws,
        source,
        "raw-aes",
        password,
        "--legacy-kdf",
        "pbkdf2",
        policy=policy,
        receipt="..",
    )
    assert (unsafe.code, unsafe.status["error"]["code"]) == (2, "USAGE_INVALID")
    assert "receipt path is not allowed" in unsafe.status["error"]["message"]
    assert not (ws.root / "migrated.cse").exists()
    assert not (ws.root / "receipt.json").exists()


def test_migrate_reads_the_password_from_the_terminal(ws: Workspace) -> None:
    source, password, _ = _legacy(ws, "csf-v2", "scrypt")
    policy = _migration_policy(ws, "csf-v2")

    def arguments(receipt: str) -> list[str]:
        return [
            "--output",
            "json",
            "--provider-config",
            ws.config(),
            "--policy",
            policy,
            "migrate",
            "--input",
            source,
            "--output",
            ws.path("migrated.cse"),
            "--context-file",
            ws.path("context.json"),
            "--legacy-format",
            "csf-v2",
            "--receipt",
            ws.path(receipt),
            "--secret-fd",
            ws.secret_fd(_pem(ws.archive)),
        ]

    prompted = ws.run(
        *arguments("receipt.json"),
        interactive=True,
        prompt=lambda _: password.decode("utf-8"),
    )
    assert prompted.code == 0, prompted.err
    blocked = ws.run(*arguments("receipt-2.json"))
    assert (blocked.code, blocked.status["error"]["code"]) == (2, "USAGE_INVALID")


def test_timeouts_cancel_cooperatively(ws: Workspace) -> None:
    result = _encrypt(ws, "--timeout", "0.000000001")
    assert (result.code, result.status["error"]["code"]) == (9, "CANCELLED")
    assert not (ws.root / "sealed.cse").exists()


def test_interrupts_and_internal_errors(
    ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(session: Any) -> Any:
        raise KeyboardInterrupt

    def broken(session: Any) -> Any:
        raise RuntimeError("secret detail: /home/alice/key.pem")

    def unknown(session: Any) -> Any:
        raise CryptographySuiteError(ErrorCode.INTERNAL_ERROR)

    for handler, code, error_code in (
        (interrupted, 9, "CANCELLED"),
        (broken, 70, "INTERNAL_ERROR"),
        (unknown, 70, "INTERNAL_ERROR"),
    ):
        monkeypatch.setattr(cli_main, "_doctor", handler)
        result = ws.run("--output", "json", "doctor")
        assert (result.code, result.status["error"]["code"]) == (code, error_code)
        assert "alice" not in result.out


def test_signals_request_cooperative_cancellation() -> None:
    cancel = _Cancellation(None)
    assert not cancel()
    cancel.on_signal(2, None)
    assert cancel()
    with pytest.raises(KeyboardInterrupt):
        cancel.on_signal(2, None)
    ticks = iter([0.0, 5.0, 11.0])
    timed = _Cancellation(10.0, clock=lambda: next(ticks))
    assert not timed()
    assert timed()


def test_signal_handlers_are_skipped_off_the_main_thread() -> None:
    entered: list[bool] = []

    def worker() -> None:
        with _signals(_Cancellation(None)):
            entered.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert entered == [True]


def test_default_streams_and_tty_detection(
    ws: Workspace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FakeStdin:
        buffer = io.BytesIO(b"")

        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    assert main(["--output", "json", "doctor"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ok"


def test_module_entry_point(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["cryptosuite", "--version"])
    with pytest.raises(SystemExit) as exited:
        runpy.run_module("cryptography_suite.cli", run_name="__main__")
    assert exited.value.code == 0
    assert capsys.readouterr().out == "cryptosuite 4.0.0.dev0\n"


def test_inconsistent_provider_configuration(ws: Workspace) -> None:
    provider = {"type": "hpke"}
    config = ws.config(providers=[provider, provider])
    result = ws.run(
        "--output", "json", "--provider-config", config, "provider", "health"
    )
    # RFC-0035 SYS-6: a provider configured twice is refused when loaded.
    assert result.code == 2
    assert "configured twice" in result.status["error"]["message"]
    sealed = ws.run(
        "--output",
        "json",
        "--provider-config",
        config,
        "encrypt",
        "--input",
        ws.path("plain.txt"),
        "--output",
        ws.path("x.cse"),
        "--context-file",
        ws.path("context.json"),
    )
    assert sealed.code == 2
    assert "configured twice" in sealed.status["error"]["message"]


@pytest.mark.skipif(not post_quantum_available(), reason="backend has no ML-KEM")
@pytest.mark.parametrize("kem", [HpkeKem.MLKEM768_X25519, HpkeKem.MLKEM1024_P384])
def test_post_quantum_identities_end_to_end(tmp_path: Path, kem: HpkeKem) -> None:
    pq = _workspace(tmp_path, kem)
    sealed = _encrypt(pq)
    assert sealed.code == 0, sealed.err
    inspected = pq.run("--output", "json", "inspect", "--input", pq.path("sealed.cse"))
    assert inspected.code == 0, inspected.err
    (recipient,) = inspected.status["result"]["metadata"]["recipients"]
    assert recipient["version"].startswith(f"{kem.value}-")

    # The identity is a two-key PKCS #8 bundle, here password-protected.
    bundle = _pem(pq.archive, b"pq passphrase")
    opened = pq.run(
        "--output",
        "json",
        "--provider-config",
        pq.config(),
        "decrypt",
        "--input",
        pq.path("sealed.cse"),
        "--output",
        pq.path("opened.txt"),
        "--context-file",
        pq.path("context.json"),
        "--context-file",
        pq.path("purpose.json"),
        "--secret-fd",
        pq.secret_fd(bundle),
        interactive=True,
        prompt=lambda _text: "pq passphrase",
    )
    assert opened.code == 0, opened.err
    assert (tmp_path / "opened.txt").read_bytes() == SECRET


def test_text_output_escapes_what_a_terminal_could_act_on() -> None:
    """RFC-0031 F-6: unauthenticated envelope text never reaches the terminal raw."""
    hostile = "cs4-policy\u202egnp.exe\u009b31mred\u2028\x85end"
    status = {
        "result": {
            "metadata": {
                "profile": "one-shot",
                "chunk_count": 1,
                "recipients": [],
                "authentication_status": "not_verified",
                "policy_id": hostile,
            }
        },
        "warnings": [],
    }
    rendered = cli_main._text("inspect", status)
    assert "\\u202e" in rendered and "\\u009b" in rendered
    assert "\\u2028" in rendered and "\\u0085" in rendered
    assert all(character not in rendered for character in "\u202e\u009b\u2028\x85")
    assert cli_main._printable("ordinary-policy_1") == "ordinary-policy_1"


# ---------------------------------------------------------------------------
# v3 key material (RFC-0034)

KEY_VECTORS = json.loads(
    (REPO_ROOT / "tests" / "vectors" / "legacy" / "v3-key-vectors.json").read_text(
        encoding="utf-8"
    )
)
KEY_PASSWORD: bytes = KEY_VECTORS["password"].encode()


def _key_file(ws: Workspace, name: str) -> str:
    vector = next(item for item in KEY_VECTORS["key_files"] if item["name"] == name)
    data = (
        bytes.fromhex(vector["der"])
        if vector["encoding"] == "der"
        else str(vector["pem"]).encode("ascii")
    )
    path = ws.root / f"{name}.key"
    path.write_bytes(data)
    return str(path)


def _v3_keystore(ws: Workspace) -> str:
    directory = ws.root / "v3-keys"
    directory.mkdir()
    for name, text in KEY_VECTORS["keystores"][0]["files"].items():
        (directory / name).write_bytes(text.encode("utf-8"))
    return str(directory)


def _keys(ws: Workspace, legacy_format: str, *extra: str, **options: Any) -> Result:
    policy = options.pop("policy", None)
    if policy is None:
        policy = _migration_policy(ws, legacy_format)
    return ws.run(
        "--output",
        options.pop("output", "json"),
        "--policy",
        policy,
        "migrate",
        "--legacy-format",
        legacy_format,
        *extra,
        **options,
    )


def test_migrate_inventories_a_v3_keystore(ws: Workspace) -> None:
    directory = _v3_keystore(ws)
    receipt = ws.path("inventory.json")
    result = _keys(ws, "local-keystore", "--input", directory, "--receipt", receipt)
    assert result.code == 0, result.err
    status = result.status
    inventory = status["result"]["inventory"]
    assert inventory["schema_version"] == "cs-key-inventory/1"
    assert status["result"]["listed"] == 4
    assert status["result"]["password_in_metadata"] == 2
    assert json.loads(Path(receipt).read_text(encoding="utf-8")) == inventory
    warnings = " ".join(status["warnings"])
    assert "password stored" in warnings and "stored unencrypted" in warnings
    assert KEY_VECTORS["password"] not in result.out
    assert "release signing" not in result.out

    text = _keys(
        ws,
        "local-keystore",
        "--input",
        directory,
        "--receipt",
        ws.path("inventory-2.json"),
        "--include-names",
        output="text",
    )
    assert text.code == 0, text.err
    assert "  listed: 4" in text.out and "warning: 2 key(s)" in text.out
    named = json.loads(Path(ws.path("inventory-2.json")).read_text(encoding="utf-8"))
    assert "release signing" in {entry.get("name") for entry in named["entries"]}


def test_migrate_reports_quarantined_keystore_entries(ws: Workspace) -> None:
    directory = ws.root / "stray-keys"
    directory.mkdir()
    (directory / "stray.pem").write_bytes(b"not a key")
    result = _keys(
        ws, "local-keystore", "--input", str(directory), "--receipt", ws.path("i.json")
    )
    assert result.code == 0, result.err
    assert result.status["result"]["quarantined"] == 1
    # Only the warnings that apply: no key here is unencrypted or exposed.
    assert result.status["warnings"] == [
        "1 entry(ies) were quarantined; see the inventory"
    ]


def test_migrate_checks_a_v3_key_file(ws: Workspace) -> None:
    receipt = ws.path("import.json")
    result = _keys(
        ws,
        "pem-der",
        "--input",
        _key_file(ws, "x25519-private-encrypted"),
        "--key-id",
        "partner",
        "--receipt",
        receipt,
        "--password-fd",
        ws.secret_fd(KEY_PASSWORD + b"\n"),
    )
    assert result.code == 0, result.err
    outcome = result.status["result"]
    assert outcome["receipt"]["schema_version"] == "cs-key-import-receipt/1"
    assert outcome["receipt"]["key"]["key_id"] == "partner"
    assert outcome["key_version"] == outcome["receipt"]["key"]["version"]
    assert outcome["public_key_text"].startswith("cs4hpke1-x25519:")
    assert json.loads(Path(receipt).read_text(encoding="utf-8")) == outcome["receipt"]
    assert any("PBKDF2" in warning for warning in result.status["warnings"])

    public = _keys(
        ws,
        "pem-der",
        "--input",
        _key_file(ws, "x25519-public-der"),
        "--key-id",
        "partner",
        "--receipt",
        ws.path("public.json"),
    )
    assert public.code == 0, public.err
    assert public.status["result"]["public_key_text"] == outcome["public_key_text"]


def test_migrate_asks_for_a_key_password_only_when_it_is_encrypted(
    ws: Workspace,
) -> None:
    prompts: list[str] = []

    def prompt(text: str) -> str:
        prompts.append(text)
        return KEY_PASSWORD.decode()

    encrypted = _keys(
        ws,
        "pem-der",
        "--input",
        _key_file(ws, "p384-private-encrypted"),
        "--key-id",
        "partner",
        "--receipt",
        ws.path("a.json"),
        interactive=True,
        prompt=prompt,
    )
    assert encrypted.code == 0, encrypted.err
    assert prompts == ["Legacy password: "]
    public = _keys(
        ws,
        "pem-der",
        "--input",
        _key_file(ws, "p384-public"),
        "--key-id",
        "partner",
        "--receipt",
        ws.path("b.json"),
        interactive=True,
        prompt=prompt,
    )
    assert public.code == 0, public.err
    assert prompts == ["Legacy password: "]
    # A file that is not a key is refused before any password is asked for.
    broken = ws.root / "broken.key"
    broken.write_bytes(b"not a key")
    refused = _keys(
        ws,
        "pem-der",
        "--input",
        str(broken),
        "--key-id",
        "partner",
        "--receipt",
        ws.path("c.json"),
        interactive=True,
        prompt=prompt,
    )
    assert (refused.code, refused.status["error"]["code"]) == (3, "FORMAT_INVALID")
    assert prompts == ["Legacy password: "]
    assert not Path(ws.path("c.json")).exists()


def test_migrate_key_refusals(ws: Workspace) -> None:
    unencrypted = _key_file(ws, "x25519-private-unencrypted")

    def run(*extra: str, **options: Any) -> Result:
        return _keys(ws, "pem-der", *extra, "--receipt", ws.path("r.json"), **options)

    denied = run("--input", unencrypted, "--key-id", "k")
    assert (denied.code, denied.status["error"]["code"]) == (5, "LEGACY_DENIED")
    granted = run(
        "--input",
        unencrypted,
        "--key-id",
        "k",
        policy=_migration_policy(ws, "pem-der", "pem-der-unencrypted"),
    )
    assert granted.code == 0, granted.err
    Path(ws.path("r.json")).unlink()
    signing = run(
        "--input",
        _key_file(ws, "ed25519-private-encrypted"),
        "--key-id",
        "k",
        "--password-fd",
        ws.secret_fd(KEY_PASSWORD),
    )
    assert (signing.code, signing.status["error"]["code"]) == (
        6,
        "CAPABILITY_UNSUPPORTED",
    )
    wrong = run(
        "--input",
        _key_file(ws, "x25519-private-encrypted"),
        "--key-id",
        "k",
        "--password-fd",
        ws.secret_fd(b"wrong"),
    )
    assert (wrong.code, wrong.status["error"]["code"]) == (4, "AUTHENTICATION_FAILED")
    public = _key_file(ws, "x25519-public")
    usage = [
        run("--input", public),
        run("--input", public, "--key-id", ""),
        run("--input", public, "--key-id", "k", "--include-names"),
        run("--input", public, "--key-id", "k", "--password-fd", ws.secret_fd(b"x")),
        run("--input", public, "--key-id", "k", "--output", ws.path("out")),
        run("--input", public, "--key-id", "k", "--execute"),
        run("--input", public, "--key-id", "k", "--secret-stdin"),
        run(
            "--input",
            _key_file(ws, "x25519-private-encrypted"),
            "--key-id",
            "k",
            "--password-fd",
            ws.secret_fd(b"\n"),
        ),
    ]
    for refused in usage:
        assert (refused.code, refused.status["error"]["code"]) == (2, "USAGE_INVALID")
    assert not Path(ws.path("r.json")).exists()


def test_migrate_keystore_refusals(ws: Workspace) -> None:
    directory = _v3_keystore(ws)

    def run(*extra: str, **options: Any) -> Result:
        return _keys(
            ws, "local-keystore", *extra, "--receipt", ws.path("i.json"), **options
        )

    denied = run("--input", directory, policy=_migration_policy(ws, "pem-der"))
    assert (denied.code, denied.status["error"]["code"]) == (5, "LEGACY_DENIED")
    missing = run("--input", ws.path("absent"))
    assert (missing.code, missing.status["error"]["code"]) == (8, "IO_FAILED")
    usage = [
        run("--input", "-"),
        run("--input", directory, "--key-id", "k"),
        run("--input", directory, "--password-fd", ws.secret_fd(b"x")),
        run("--input", directory, "--context-file", ws.path("context.json")),
        run("--input", directory, "--legacy-kdf", "scrypt"),
        run("--input", directory, "--backup-confirmed"),
        run("--input", directory, "--overwrite"),
        run("--input", directory, "--secret-fd", ws.secret_fd(b"x")),
    ]
    for refused in usage:
        assert (refused.code, refused.status["error"]["code"]) == (2, "USAGE_INVALID")
    assert not Path(ws.path("i.json")).exists()


def test_content_migrations_still_need_their_options(ws: Workspace) -> None:
    source, password, _ = _legacy(ws, "raw-aes", "scrypt")
    policy = _migration_policy(ws, "raw-aes")
    for extra in (
        ("--key-id", "k"),
        ("--include-names",),
    ):
        refused = _migrate(
            ws,
            source,
            "raw-aes",
            password,
            "--legacy-kdf",
            "scrypt",
            *extra,
            policy=policy,
        )
        assert (refused.code, refused.status["error"]["code"]) == (2, "USAGE_INVALID")
    bare = ws.run(
        "--output",
        "json",
        "--policy",
        policy,
        "migrate",
        "--legacy-format",
        "raw-aes",
        "--input",
        source,
        "--receipt",
        ws.path("receipt.json"),
    )
    assert (bare.code, bare.status["error"]["code"]) == (2, "USAGE_INVALID")
    assert "--output and --context-file" in bare.status["error"]["message"]


# ---------------------------------------------------------------------------
# Blind review (RFC-0035): SYS-2, SYS-3, SYS-5


def test_the_status_file_never_replaces_a_file(ws: Workspace) -> None:
    """SYS-2: an existing file at the status path is left untouched."""
    existing = ws.root / "report.txt"
    existing.write_text("the quarterly report", encoding="utf-8")
    result = ws.run("--status-file", str(existing), "doctor")
    assert result.code == 8
    assert existing.read_text(encoding="utf-8") == "the quarterly report"
    fresh = ws.root / "status.json"
    assert ws.run("--status-file", str(fresh), "doctor").code == 0
    assert json.loads(fresh.read_text(encoding="ascii"))["status"] == "ok"


def _session(status_file: str | None) -> Any:
    from types import SimpleNamespace

    errors = io.StringIO()
    return SimpleNamespace(
        args=SimpleNamespace(
            status_file=status_file, output="json", quiet=False, label="inspect"
        ),
        stderr=errors,
        log=lambda level, message: errors.write(f"{level}: {message}\n"),
    )


def test_json_status_escapes_what_a_terminal_could_act_on(tmp_path: Path) -> None:
    """SYS-3 and SYS-5: untrusted text reaches stdout and files as escapes."""
    hostile = "key\u009b31m\u009d0;title\u0007\u202eexe\ud800end"
    status: dict[str, Any] = {
        "result": {"key_id": hostile},
        "error": None,
        "warnings": [],
    }
    out = io.StringIO()
    target = tmp_path / "status.json"
    assert cli_main._deliver(_session(str(target)), out, status, 0) == 0
    for text in (out.getvalue(), target.read_text(encoding="ascii")):
        assert text.isascii()
        assert json.loads(text)["result"]["key_id"] == hostile


def test_recipient_key_ids_are_validated_and_unique(ws: Workspace) -> None:
    """RFC-0035 SYS-4 and SYS-6: no key_id the reader could misread."""
    public = public_key_text(ws.archive.public_key())
    other = public_key_text(ws.successor.public_key())
    for recipients, message in (
        ([{"key_id": "k\u0001", "public_key": public}], "key_id is invalid"),
        (
            [
                {"key_id": "archive", "public_key": public},
                {"key_id": "archive", "public_key": other},
            ],
            "listed twice",
        ),
    ):
        config = ws.config(providers=[{"type": "hpke", "recipients": recipients}])
        result = ws.run(
            "--output", "json", "--provider-config", config, "provider", "health"
        )
        assert result.code == 2
        assert message in result.status["error"]["message"]
    config = ws.config(
        providers=[{"type": "hpke", "identity": {"key_id": ""}}], keys={}
    )
    result = ws.run(
        "--output", "json", "--provider-config", config, "provider", "health"
    )
    assert result.code == 2


def test_a_key_of_an_unconfigured_provider_is_inconsistent(ws: Workspace) -> None:
    config = ws.config(providers=[{"type": "hpke", "provider_id": "com.example.hpke"}])
    result = ws.run(
        "--output",
        "json",
        "--provider-config",
        config,
        "encrypt",
        "--input",
        ws.path("plain.txt"),
        "--output",
        ws.path("x.cse"),
        "--context-file",
        ws.path("context.json"),
    )
    assert result.code == 2
    assert "inconsistent" in result.status["error"]["message"]


def test_a_status_file_that_cannot_be_published_is_aborted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RFC-0035 SYS-2: a failed status publication leaves nothing behind."""
    aborted: list[bool] = []

    class Failing:
        max_write_size = 1 << 20

        def write(self, chunk: bytes) -> None:
            del chunk

        def commit(self) -> None:
            raise OSError("disk full")

        def abort(self) -> None:
            aborted.append(True)

    monkeypatch.setattr(cli_main, "file_sink", lambda **_: Failing())
    with pytest.raises(OSError):
        cli_main._write_status(str(tmp_path / "status.json"), "{}")
    assert aborted == [True]
    status: dict[str, Any] = {"result": {}, "error": None, "warnings": []}
    session = _session(str(tmp_path / "status.json"))
    assert cli_main._deliver(session, io.StringIO(), status, 0) == 8
