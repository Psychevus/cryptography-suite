"""The stable ``cryptosuite`` command (RFC-0009, RFC-0015).

The command tree is exactly::

    cryptosuite encrypt | decrypt | inspect | rewrap | migrate
    cryptosuite provider health
    cryptosuite policy validate
    cryptosuite doctor

Protected output is only ever written through the transactional file sink,
so a failed or interrupted command never leaves partial output. Secrets come
only from an inherited descriptor, stdin, or a TTY prompt. The final status
is one ``cryptosuite-status/1`` JSON object (``--output json`` or
``--status-file``) or a short text summary; it never contains paths,
context values, key material, or plaintext.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import platform
import secrets
import signal
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import FrameType
from typing import Any, BinaryIO, Final, NoReturn, TextIO

import cryptography
from cryptography.hazmat.backends.openssl import backend as openssl_backend

from .. import __version__
from ..envelope import EnvelopeMetadata
from ..envelope import codec as envelope_codec
from ..envelope.suites import SUITE_1_NAME
from ..errors import CryptographySuiteError, ErrorCode, OperationalError
from ..legacy import LegacyFormat, LegacyKdf
from ..legacy._keys import MAX_KEY_FILE_BYTES, key_structure
from ..migration import (
    INVENTORY_SCHEMA,
    KEY_IMPORT_SCHEMA,
    RECEIPT_SCHEMA,
    KeyPurpose,
    import_legacy_key,
    inventory_keystore,
    migrate_legacy,
)
from ..policy import SCHEMA as POLICY_SCHEMA
from ..policy import Policy, fips_backend_active
from ..protector import Protector, inspect_envelope
from ..providers import KeyProvider, ProviderRequest
from ..providers.hpke import HpkeKem, HpkeRecipientProvider
from ..streaming import TransactionalSink, file_sink, filesystem_capabilities
from .config import (
    CONTEXT_SCHEMA,
    PROVIDER_CONFIG_SCHEMA,
    ProviderConfig,
    UsageError,
    load_context,
    load_policy,
    load_provider_config,
    open_secret_descriptor,
    read_secret,
)

STATUS_SCHEMA: Final = "cryptosuite-status/1"
_KEY_FORMATS: Final = frozenset(
    {LegacyFormat.LOCAL_KEYSTORE.value, LegacyFormat.PEM_DER.value}
)
_MAX_TIMEOUT_SECONDS: Final = 24 * 60 * 60
_LOG_LEVELS: Final = {"error": 0, "warning": 1, "info": 2}

#: Error code -> (category, exit code). Anything else is a redacted internal
#: error (exit 70). Exit codes are stable (RFC-0009).
_ERROR_CLASSES: Final[dict[ErrorCode, tuple[str, int]]] = {
    ErrorCode.FORMAT_INVALID: ("envelope", 3),
    ErrorCode.FORMAT_UNSUPPORTED: ("envelope", 3),
    ErrorCode.LIMIT_EXCEEDED: ("envelope", 3),
    ErrorCode.CRITICAL_FIELD_UNSUPPORTED: ("envelope", 3),
    ErrorCode.TRAILING_DATA: ("envelope", 3),
    ErrorCode.AUTHENTICATION_FAILED: ("authentication", 4),
    ErrorCode.CONTEXT_MISMATCH: ("context", 4),
    ErrorCode.POLICY_INVALID: ("policy", 2),
    ErrorCode.POLICY_DENIED: ("policy", 5),
    ErrorCode.KEY_STATE_DENIED: ("policy", 5),
    ErrorCode.LEGACY_DENIED: ("policy", 5),
    ErrorCode.PROVIDER_AUTH_FAILED: ("provider", 6),
    ErrorCode.KEY_NOT_FOUND: ("provider", 6),
    ErrorCode.KEY_VERSION_STALE: ("provider", 6),
    ErrorCode.CAPABILITY_UNSUPPORTED: ("provider", 6),
    ErrorCode.PROVIDER_UNAVAILABLE: ("provider", 7),
    ErrorCode.PROVIDER_TIMEOUT: ("provider", 7),
    ErrorCode.PROVIDER_RATE_LIMITED: ("provider", 7),
    ErrorCode.IO_FAILED: ("operational", 8),
    ErrorCode.OUTPUT_EXISTS: ("operational", 8),
    ErrorCode.CANCELLED: ("operational", 9),
    ErrorCode.MIGRATION_INCOMPLETE: ("migration", 10),
    ErrorCode.MIGRATION_VERIFY_FAILED: ("migration", 10),
    ErrorCode.MIGRATION_CONFLICT: ("migration", 10),
}


class _ParserExit(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class _Cancellation:
    """Cooperative cancellation: a signal, or the ``--timeout`` deadline."""

    def __init__(
        self,
        timeout: float | None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._deadline = None if timeout is None else clock() + timeout
        self.interrupted = False

    def __call__(self) -> bool:
        return self.interrupted or (
            self._deadline is not None and self._clock() >= self._deadline
        )

    def on_signal(self, signum: int, frame: FrameType | None) -> None:
        del signum, frame
        if self.interrupted:
            # A second interrupt stops at once; sinks still abort on unwind.
            raise KeyboardInterrupt
        self.interrupted = True


@contextlib.contextmanager
def _signals(cancel: _Cancellation) -> Iterator[None]:
    previous: dict[int, Any] = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous[signum] = signal.signal(signum, cancel.on_signal)
    except ValueError:
        # Signal handlers can only be installed from the main thread; an
        # embedding application keeps its own handling.
        pass
    try:
        yield
    finally:
        for restored, handler in previous.items():
            signal.signal(restored, handler)


@dataclass
class _Session:
    args: argparse.Namespace
    stdin: BinaryIO
    stderr: TextIO
    interactive: bool
    prompt: Callable[[str], str]
    cancel: _Cancellation
    operation_id: str
    warnings: list[str] = field(default_factory=list)

    def log(self, level: str, message: str) -> None:
        if _LOG_LEVELS[level] <= _LOG_LEVELS[self.args.log_level]:
            self.stderr.write(f"cryptosuite: {level}: {message}\n")


# ---------------------------------------------------------------------------
# Inputs and outputs


@contextlib.contextmanager
def _input(session: _Session) -> Iterator[BinaryIO]:
    path: str = session.args.input
    if path == "-":
        yield session.stdin
        return
    try:
        handle = open(path, "rb")  # noqa: SIM115 - closed by the with below
    except OSError:
        raise OperationalError(ErrorCode.IO_FAILED) from None
    with handle:
        yield handle


def _output_sink(
    session: _Session, policy: Policy, source: BinaryIO
) -> TransactionalSink:
    path: str = session.args.output_path
    if path == "-":
        raise UsageError("protected output must be a file; stdout cannot be committed")
    target = Path(path).absolute()
    try:
        return file_sink(
            output_root=target.parent,
            relative_destination=target.name,
            policy=policy,
            overwrite=session.args.overwrite,
            source=source,
        )
    except ValueError:
        raise UsageError("the output path is not allowed") from None


def _secret_reader(session: _Session) -> Callable[[], bytes] | None:
    args = session.args
    if args.secret_fd is not None:

        def from_descriptor() -> bytes:
            with open_secret_descriptor(args.secret_fd) as stream:
                return read_secret(stream)

        return from_descriptor
    if args.secret_stdin:
        if args.input == "-":
            raise UsageError("--secret-stdin cannot be used when the input is stdin")
        return lambda: read_secret(session.stdin)
    return None


def _password(session: _Session) -> bytes:
    if not session.interactive:
        raise UsageError("the private key is encrypted and prompting is disabled")
    return session.prompt("Private key password: ").encode("utf-8")


def _providers(
    session: _Session, *, needs_secret: bool
) -> tuple[ProviderConfig, tuple[KeyProvider, ...]]:
    config = load_provider_config(session.args.provider_config)
    secret = _secret_reader(session) if needs_secret else None
    if needs_secret and config.needs_secret and secret is None:
        raise UsageError("a private key is required: use --secret-fd or --secret-stdin")
    return config, config.build(secret=secret, password=lambda: _password(session))


def _protector(
    session: _Session, policy: Policy, *, needs_secret: bool
) -> tuple[Protector, ProviderConfig]:
    config, providers = _providers(session, needs_secret=needs_secret)
    # Every key the operator named in the configuration is trusted for
    # opening; nothing an envelope names on its own is (RFC-0031).
    recipient_keys = {config.primary_key, *config.additional_keys}
    configured = {provider.provider_id for provider in providers}
    decryption_keys = [
        key
        for key in dict.fromkeys(config.keys.values())
        if key not in recipient_keys and key.provider_id in configured
    ]
    try:
        protector = Protector(
            providers=providers,
            policy=policy,
            primary_key=config.primary_key,
            additional_keys=config.additional_keys,
            decryption_keys=decryption_keys,
        )
    except (TypeError, ValueError):
        raise UsageError("the provider configuration is inconsistent") from None
    return protector, config


def _metadata(metadata: EnvelopeMetadata) -> dict[str, Any]:
    return {
        "format_name": metadata.format_name,
        "profile": metadata.profile,
        "major_version": metadata.major_version,
        "minor_version": metadata.minor_version,
        "algorithm_suite": metadata.algorithm_suite,
        "recipients": [
            {
                "provider_id": key.provider_id,
                "key_id": key.key_id,
                "version": key.version,
            }
            for key in metadata.recipients
        ],
        "plaintext_size": metadata.plaintext_size,
        "ciphertext_size": metadata.ciphertext_size,
        "chunk_count": metadata.chunk_count,
        "context_commitment_id": metadata.context_commitment_id,
        "created_at": (
            None if metadata.created_at is None else metadata.created_at.isoformat()
        ),
        "critical_features": list(metadata.critical_features),
        "policy_id": metadata.policy_id,
        "authentication_status": metadata.authentication_status.value,
    }


# ---------------------------------------------------------------------------
# Commands


def _encrypt(session: _Session) -> dict[str, Any]:
    policy = load_policy(session.args.policy)
    protector, _ = _protector(session, policy, needs_secret=False)
    context = load_context(session.args.context_file)
    with _input(session) as source:
        sink = _output_sink(session, policy, source)
        metadata = protector.seal_stream(
            source, sink, context=context, cancel=session.cancel
        )
    return {"metadata": _metadata(metadata)}


def _decrypt(session: _Session) -> dict[str, Any]:
    policy = load_policy(session.args.policy)
    protector, _ = _protector(session, policy, needs_secret=True)
    context = load_context(session.args.context_file)
    with _input(session) as source:
        sink = _output_sink(session, policy, source)
        metadata = protector.open_stream(
            source, sink, context=context, cancel=session.cancel
        )
    return {"metadata": _metadata(metadata)}


def _inspect(session: _Session) -> dict[str, Any]:
    policy = load_policy(session.args.policy)
    with _input(session) as source:
        metadata = inspect_envelope(source, policy=policy)
    return {"metadata": _metadata(metadata)}


def _rewrap(session: _Session) -> dict[str, Any]:
    policy = load_policy(session.args.policy)
    protector, config = _protector(session, policy, needs_secret=True)
    destination = config.key(session.args.destination_key)
    replace = (
        None
        if session.args.replace_key is None
        else config.key(session.args.replace_key)
    )
    with _input(session) as source:
        sink = _output_sink(session, policy, source)
        metadata = protector.rewrap_stream(
            source,
            sink,
            destination_key=destination,
            replace=replace,
            cancel=session.cancel,
        )
    return {"metadata": _metadata(metadata)}


def _legacy_password(session: _Session) -> bytes:
    """The v3 password: from a descriptor or the terminal, never argv or env."""
    if session.args.password_fd is not None:
        with open_secret_descriptor(session.args.password_fd) as stream:
            password = read_secret(stream)
        # One trailing newline is what `echo` and most files add.
        return password.removesuffix(b"\n").removesuffix(b"\r")
    if not session.interactive:
        raise UsageError("the legacy password needs --password-fd or a terminal")
    return session.prompt("Legacy password: ").encode("utf-8")


def _receipt_sink(session: _Session, policy: Policy) -> TransactionalSink:
    receipt_path = Path(session.args.receipt).absolute()
    try:
        return file_sink(
            output_root=receipt_path.parent,
            relative_destination=receipt_path.name,
            policy=policy,
        )
    except ValueError:
        raise UsageError("the receipt path is not allowed") from None


def _refuse_options(session: _Session, options: dict[str, object]) -> None:
    for option, value in options.items():
        if value:
            raise UsageError(f"{option} is not used with {session.args.legacy_format}")


def _migrate(session: _Session) -> dict[str, Any]:
    args = session.args
    if args.legacy_format in _KEY_FORMATS:
        return _migrate_keys(session)
    _refuse_options(
        session, {"--key-id": args.key_id, "--include-names": args.include_names}
    )
    if args.output_path is None or args.context_file is None:
        raise UsageError(f"{args.legacy_format} needs --output and --context-file")
    policy = load_policy(args.policy)
    context = load_context(args.context_file)
    kdf = None if args.legacy_kdf is None else LegacyKdf(args.legacy_kdf)
    protector, _ = _protector(session, policy, needs_secret=True)
    password = _legacy_password(session)
    receipt_sink = _receipt_sink(session, policy)
    try:
        with _input(session) as source:
            destination = (
                _output_sink(session, policy, source) if args.execute else None
            )
            try:
                receipt = migrate_legacy(
                    protector,
                    source,
                    destination,
                    legacy_format=args.legacy_format,
                    password=password,
                    context=context,
                    kdf=kdf,
                    backup_confirmed=args.backup_confirmed,
                    cancel=session.cancel,
                )
            except ValueError:
                raise UsageError(
                    "this legacy format needs --legacy-kdf, or the KDF does not "
                    "match the file"
                ) from None
        document = receipt.to_json()
        receipt_sink.write(document.encode("utf-8") + b"\n")
        receipt_sink.commit()
    except BaseException:
        receipt_sink.abort()
        raise
    session.warnings.extend(receipt.warnings)
    return {"receipt": json.loads(document)}


def _migrate_keys(session: _Session) -> dict[str, Any]:
    """Inventory a v3 keystore, or check and describe one v3 key file."""
    args = session.args
    _refuse_options(
        session,
        {
            "--output": args.output_path,
            "--overwrite": args.overwrite,
            "--context-file": args.context_file,
            "--legacy-kdf": args.legacy_kdf,
            "--backup-confirmed": args.backup_confirmed,
            "--execute": args.execute,
            "--secret-fd": args.secret_fd is not None,
            "--secret-stdin": args.secret_stdin,
        },
    )
    keystore = args.legacy_format == LegacyFormat.LOCAL_KEYSTORE.value
    if keystore:
        _refuse_options(
            session, {"--key-id": args.key_id, "--password-fd": args.password_fd}
        )
        if args.input == "-":
            raise UsageError("a local keystore is a directory, not stdin")
    else:
        _refuse_options(session, {"--include-names": args.include_names})
        if args.key_id is None:
            raise UsageError("pem-der needs --key-id, the name the key will have")
    policy = load_policy(args.policy)
    receipt_sink = _receipt_sink(session, policy)
    try:
        if keystore:
            result = _inventory(session, policy)
        else:
            result = _import_key(session, policy)
        receipt_sink.write(result.pop("document").encode("utf-8") + b"\n")
        receipt_sink.commit()
    except BaseException:
        receipt_sink.abort()
        raise
    return result


def _inventory(session: _Session, policy: Policy) -> dict[str, Any]:
    inventory = inventory_keystore(
        Path(session.args.input),
        policy=policy,
        include_names=session.args.include_names,
    )
    document = inventory.to_json()
    parsed = json.loads(document)
    summary = parsed["summary"]
    if summary["password_in_metadata"]:
        session.warnings.append(
            f"{summary['password_in_metadata']} key(s) have their password stored "
            "beside them; treat them as unencrypted and replace them"
        )
    if summary["unencrypted"]:
        session.warnings.append(
            f"{summary['unencrypted']} private key(s) are stored unencrypted"
        )
    if summary["quarantined"]:
        session.warnings.append(
            f"{summary['quarantined']} entry(ies) were quarantined; see the inventory"
        )
    return {"document": document, "inventory": parsed, **summary}


def _import_key(session: _Session, policy: Policy) -> dict[str, Any]:
    with _input(session) as source:
        data = source.read(MAX_KEY_FILE_BYTES + 1)
    # The structure, not a guess, decides whether a password is asked for.
    _, structure, _ = key_structure(data)
    password = None
    if structure == "encrypted":
        password = _legacy_password(session)
    else:
        _refuse_options(session, {"--password-fd": session.args.password_fd})
    try:
        receipt = import_legacy_key(
            HpkeRecipientProvider(),
            session.args.key_id,
            data,
            policy=policy,
            purpose=KeyPurpose.HPKE_RECIPIENT,
            password=password,
        )
    except ValueError:
        raise UsageError(
            "the key id is not valid, or the password is empty or too long"
        ) from None
    document = receipt.to_json()
    session.warnings.extend(receipt.warnings)
    return {
        "document": document,
        "receipt": json.loads(document),
        "key_version": receipt.key.version,
        "public_key_text": receipt.public_key_text,
    }


def _provider_health(session: _Session) -> dict[str, Any]:
    policy = load_policy(session.args.policy)
    _, providers = _providers(session, needs_secret=False)
    request = ProviderRequest(
        deadline=datetime.now(UTC) + timedelta(milliseconds=policy.provider_timeout_ms),
        cancel=session.cancel,
        operation_id=session.operation_id,
    )
    results = []
    for provider in providers:
        health = provider.health_check(request=request)
        results.append(
            {
                "provider_id": health.provider_id,
                "status": health.status.value,
                "observed_at": health.observed_at.isoformat(),
            }
        )
    return {"providers": results}


def _policy_validate(session: _Session) -> dict[str, Any]:
    if session.args.policy is None:
        raise UsageError("--policy is required for policy validate")
    policy = load_policy(session.args.policy)
    return {"policy_id": policy.policy_id, "profile": policy.profile}


def _doctor(session: _Session) -> dict[str, Any]:
    result: dict[str, Any] = {
        "cryptosuite_version": __version__,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": sys.platform,
        "cryptography_version": cryptography.__version__,
        "openssl_version": openssl_backend.openssl_version_text(),
        "hpke_kems": [kem.value for kem in HpkeKem],
        "ml_kem_available": bool(openssl_backend.mlkem_supported()),
        "fips_backend": fips_backend_active(),
        "filesystem": dict(filesystem_capabilities(tempfile.gettempdir())),
        # What this build reads and writes, reported offline (RFC-0010).
        "envelope_format": {
            "name": envelope_codec.FORMAT_NAME,
            "version": (
                f"{envelope_codec.MAJOR_VERSION}.{envelope_codec.MINOR_VERSION}"
            ),
            "profiles": sorted(envelope_codec.PROFILE_NAMES.values()),
            "suites": [SUITE_1_NAME],
        },
        "schemas": sorted(
            (
                STATUS_SCHEMA,
                PROVIDER_CONFIG_SCHEMA,
                CONTEXT_SCHEMA,
                POLICY_SCHEMA,
                RECEIPT_SCHEMA,
                INVENTORY_SCHEMA,
                KEY_IMPORT_SCHEMA,
            )
        ),
    }
    if session.args.policy is not None:
        result["policy_id"] = load_policy(session.args.policy).policy_id
    if session.args.provider_config is not None:
        load_provider_config(session.args.provider_config)
        result["provider_config"] = "valid"
    return result


# ---------------------------------------------------------------------------
# Parser


def _timeout(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("not a number") from None
    if not 0 < seconds <= _MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError("out of range")
    return seconds


def _descriptor(value: str) -> int:
    if not value.isdigit():
        raise argparse.ArgumentTypeError("not a descriptor")
    return int(value)


def _build_parser(out: TextIO) -> argparse.ArgumentParser:
    class Parser(argparse.ArgumentParser):
        def error(self, message: str) -> NoReturn:
            # argparse messages can echo argument values such as paths.
            del message
            raise UsageError("invalid arguments; see --help")

        def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
            del message
            raise _ParserExit(status)

        def _print_message(self, message: str, file: Any = None) -> None:
            del file
            out.write(message)

    parser = Parser(
        prog="cryptosuite",
        description="Policy-driven envelope encryption (cryptography-suite v4).",
        epilog=(
            "Exit codes: 0 success, 2 usage or policy invalid, 3 malformed "
            "envelope, 4 authentication or context failure, 5 policy denied, "
            "6 key or provider refused, 7 provider unavailable, 8 I/O or "
            "existing output, 9 cancelled, 10 migration, 70 internal error. "
            "Private keys are read only from --secret-fd or --secret-stdin, "
            "and their password only from a terminal prompt."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"cryptosuite {__version__}"
    )
    parser.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="status on stdout: a short summary, or one cryptosuite-status/1 "
        "JSON object (default: text)",
    )
    parser.add_argument(
        "--status-file",
        metavar="PATH",
        help="also write the JSON status to PATH, a new file (never an existing "
        "one, and never through a link)",
    )
    parser.add_argument(
        "--policy",
        metavar="PATH",
        help="policy JSON document (default: the built-in default policy)",
    )
    parser.add_argument(
        "--provider-config",
        metavar="PATH",
        help="cryptosuite-provider-config/1 file naming the keys to use",
    )
    parser.add_argument(
        "--timeout",
        type=_timeout,
        metavar="SECONDS",
        help="cancel the operation after SECONDS; output is never left partial",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt; fail instead of asking for a password",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="no text summary on success"
    )
    parser.add_argument(
        "--log-level",
        choices=tuple(_LOG_LEVELS),
        default="warning",
        help="diagnostics on stderr (default: warning)",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def command(
        name: str,
        handler: Callable[[_Session], dict[str, Any]],
        help_text: str,
        container: Any = commands,
        label: str | None = None,
    ) -> argparse.ArgumentParser:
        sub: argparse.ArgumentParser = container.add_parser(name, help=help_text)
        sub.set_defaults(handler=handler, label=label or name)
        return sub

    def io_options(
        sub: argparse.ArgumentParser, *, output: bool = True, required: bool = True
    ) -> None:
        sub.add_argument(
            "--input",
            required=True,
            metavar="PATH|-",
            help="input file, or - for stdin",
        )
        if output:
            sub.add_argument(
                "--output",
                dest="output_path",
                required=required,
                metavar="PATH",
                help="output file; it appears only once the operation succeeds",
            )
            sub.add_argument(
                "--overwrite",
                action="store_true",
                help="replace an existing output file, if the policy allows it",
            )

    def secret_options(sub: argparse.ArgumentParser) -> None:
        group = sub.add_mutually_exclusive_group()
        group.add_argument(
            "--secret-fd",
            type=_descriptor,
            metavar="FD",
            help="read the private key PEM from inherited descriptor FD (3 or above)",
        )
        group.add_argument(
            "--secret-stdin",
            action="store_true",
            help="read the private key PEM from stdin",
        )

    def context_option(sub: argparse.ArgumentParser, *, required: bool = True) -> None:
        sub.add_argument(
            "--context-file",
            action="append",
            required=required,
            metavar="PATH",
            help="cryptosuite-context/1 file; repeat to merge several",
        )

    encrypt = command("encrypt", _encrypt, "seal a file to the configured keys")
    io_options(encrypt)
    context_option(encrypt)

    decrypt = command("decrypt", _decrypt, "open a file into a new file")
    io_options(decrypt)
    context_option(decrypt)
    secret_options(decrypt)

    inspect = command("inspect", _inspect, "show unverified envelope metadata")
    io_options(inspect, output=False)

    rewrap = command("rewrap", _rewrap, "move an envelope to another key")
    io_options(rewrap)
    rewrap.add_argument(
        "--destination-key",
        required=True,
        metavar="NAME",
        help="name of the destination key in the provider configuration",
    )
    rewrap.add_argument(
        "--replace-key",
        metavar="NAME",
        help="name of the recipient key to replace (default: the destination's "
        "own key if present, otherwise the key that unwrapped)",
    )
    secret_options(rewrap)

    migrate = command(
        "migrate",
        _migrate,
        "move a v3 file into v4, inventory a v3 keystore, or check a v3 key file",
    )
    io_options(migrate, required=False)
    context_option(migrate, required=False)
    migrate.add_argument(
        "--legacy-format",
        required=True,
        choices=tuple(item.value for item in LegacyFormat),
        help="the legacy format of the input; local-keystore and pem-der are "
        "v3 keys, the others encrypted files (which need --output and "
        "--context-file)",
    )
    migrate.add_argument(
        "--receipt",
        required=True,
        metavar="PATH",
        help="where to write the receipt, or the inventory of a keystore; "
        "must not exist",
    )
    migrate.add_argument(
        "--key-id",
        metavar="NAME",
        help="pem-der: the name the key will have as an HPKE recipient",
    )
    migrate.add_argument(
        "--include-names",
        action="store_true",
        help="local-keystore: also report the key names v3 stored",
    )
    migrate.add_argument(
        "--legacy-kdf",
        choices=("scrypt", "pbkdf2", "argon2"),
        help="the key derivation the file was written with; required for "
        "raw-aes and password-aes-v3, which do not record it",
    )
    migrate.add_argument(
        "--password-fd",
        type=_descriptor,
        metavar="FD",
        help="read the legacy password from inherited descriptor FD "
        "(otherwise it is asked for on the terminal)",
    )
    migrate.add_argument(
        "--backup-confirmed",
        action="store_true",
        help="confirm a recoverable backup of the input exists; required "
        "with --execute",
    )
    secret_options(migrate)
    mode = migrate.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="perform and verify the whole migration, then write only the "
        "receipt (default)",
    )
    mode.add_argument("--execute", action="store_true", help="publish the new envelope")

    provider = commands.add_parser("provider", help="provider operations")
    provider_commands = provider.add_subparsers(dest="provider_command", required=True)
    command(
        "health",
        _provider_health,
        "check the configured providers",
        provider_commands,
        "provider health",
    )

    policy = commands.add_parser("policy", help="policy operations")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    command(
        "validate",
        _policy_validate,
        "validate --policy offline",
        policy_commands,
        "policy validate",
    )

    command("doctor", _doctor, "check versions, configuration, and the platform")
    return parser


# ---------------------------------------------------------------------------
# Status


def _error(
    code: str, category: str, message: str, retryable: bool, details: dict[str, Any]
) -> dict[str, Any]:
    return {
        "code": code,
        "category": category,
        "message": message,
        "retryable": retryable,
        "details": details,
    }


def _classify(failure: BaseException) -> tuple[dict[str, Any], int]:
    if isinstance(failure, UsageError):
        return _error("USAGE_INVALID", "usage", str(failure), False, {}), 2
    if isinstance(failure, KeyboardInterrupt):
        failure = OperationalError(ErrorCode.CANCELLED)
    if isinstance(failure, CryptographySuiteError):
        category, exit_code = _ERROR_CLASSES.get(failure.code, ("internal", 70))
        return (
            _error(
                failure.code.value,
                category,
                str(failure),
                failure.retryable,
                dict(failure.details),
            ),
            exit_code,
        )
    internal = OperationalError(ErrorCode.INTERNAL_ERROR)
    return _error(internal.code.value, "internal", str(internal), False, {}), 70


def _printable(text: str) -> str:
    """Escape what a terminal could act on or render deceptively.

    Envelope fields reach the terminal unauthenticated. The format already
    rejects C0 controls; this also escapes C1 controls (such as CSI, U+009B),
    bidirectional overrides, and other non-printing characters (RFC-0031).
    """
    return "".join(
        character if character.isprintable() else f"\\u{ord(character):04x}"
        for character in text
    )


def _text(label: str, status: dict[str, Any]) -> str:
    result = status["result"]
    lines = [f"{label}: ok"]
    metadata = result.get("metadata")
    if metadata is not None:
        lines.append(
            f"  {metadata['profile']} envelope, {metadata['chunk_count']} records, "
            f"{len(metadata['recipients'])} recipient(s), "
            f"{metadata['authentication_status']}"
        )
        lines.append(f"  policy {_printable(metadata['policy_id'])}")
    else:
        lines.extend(
            f"  {key}: {json.dumps(value)}"
            for key, value in result.items()
            if not isinstance(value, dict)
        )
    lines.extend(f"  warning: {warning}" for warning in status["warnings"])
    return "\n".join(lines) + "\n"


def _write_status(path: str, encoded: str) -> None:
    """Publish the status file like any output: no link, no overwrite."""
    target = Path(path).absolute()
    sink = file_sink(
        output_root=target.parent, relative_destination=target.name, policy=Policy()
    )
    try:
        sink.write(encoded.encode("ascii") + b"\n")
        sink.commit()
    except BaseException:
        sink.abort()
        raise


def _deliver(
    session: _Session,
    out: TextIO,
    status: dict[str, Any],
    exit_code: int,
) -> int:
    # ASCII escapes every control, format, and unpaired surrogate character
    # that untrusted text could carry to a terminal (RFC-0035 SYS-3, SYS-5).
    encoded = json.dumps(status, separators=(",", ":"), ensure_ascii=True)
    if session.args.status_file is not None:
        try:
            _write_status(session.args.status_file, encoded)
        except (OSError, ValueError, CryptographySuiteError):
            session.log("error", "the status file could not be written")
            exit_code = exit_code or 8
    if session.args.output == "json":
        out.write(encoded + "\n")
    elif status["error"] is not None:
        error = status["error"]
        session.stderr.write(f"cryptosuite: {error['message']} ({error['code']})\n")
    elif not session.args.quiet:
        out.write(_text(session.args.label, status))
    return exit_code


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: BinaryIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    prompt: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
) -> int:
    """Run one command and return its RFC-0009 exit code."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        args = _build_parser(out).parse_args(argv)
    except _ParserExit as exit_request:
        return exit_request.status
    except UsageError as usage_error:
        err.write(f"cryptosuite: {usage_error}\n")
        return 2
    session = _Session(
        args=args,
        stdin=sys.stdin.buffer if stdin is None else stdin,
        stderr=err,
        interactive=(
            not args.non_interactive
            and (sys.stdin.isatty() if interactive is None else interactive)
        ),
        prompt=prompt,
        cancel=_Cancellation(args.timeout),
        operation_id="op_" + secrets.token_hex(16),
    )
    session.log("info", f"{args.label} started")
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    exit_code = 0
    with _signals(session.cancel):
        try:
            result = args.handler(session)
        except (Exception, KeyboardInterrupt) as failure:
            error, exit_code = _classify(failure)
    # The final status already carries any error; the log line is a trace.
    session.log(
        "info",
        f"{args.label} {'finished' if error is None else 'failed: ' + error['code']}",
    )
    status = {
        "schema_version": STATUS_SCHEMA,
        "command": args.label,
        "status": "ok" if error is None else "error",
        "operation_id": session.operation_id,
        "result": result,
        "warnings": session.warnings,
        "error": error,
    }
    return _deliver(session, out, status, exit_code)


__all__ = ["STATUS_SCHEMA", "main"]
