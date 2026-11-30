#!/usr/bin/env python3
"""The envelope conformance suite (RFC-0029): corpus, adapters, and runner.

The corpus (``conformance/envelope-v4.0-corpus.json``) holds envelopes with
the outcome a conforming reader must produce for each: the plaintext, or a
specification section 10 error code. Envelopes are sealed for a simple test
provider (AES-256-GCM under a per-key KEK, nonce first, additional data =
SHA-256(protected bytes)) whose KEKs the corpus publishes, so an
implementation in any language needs only a few lines to take part.

An *adapter* is any command that receives the corpus path as its last
argument and prints a JSON array with one outcome per case, in order:
``{"ok": true, "plaintext_hex": ...}`` or ``{"ok": false, "code": ...}``.

    python tools/conformance.py check                 # the reference reader
    python tools/conformance.py run -- node \
        interop/javascript/test/differential-runner.mjs
    python tools/conformance.py generate --force      # rewrite the corpus
    python tools/conformance.py generate --check      # fail if it is stale

Generation is byte-for-byte reproducible on every Python version: every
choice, data key, message identifier, and nonce comes from SHAKE-256 over a
fixed seed (the protector's random source is replaced only while the corpus
is generated).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import subprocess
import sys
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import cryptography_suite.protector as protector_module
from cryptography_suite import (
    AuthenticationError,
    CryptographySuiteError,
    EncryptionContext,
    ErrorCode,
    KeyRef,
    Policy,
    Protector,
    ProviderError,
)
from cryptography_suite.providers import (
    KeyCapability,
    KeyDescription,
    ProviderHealth,
    ProviderHealthStatus,
    ProviderKeyState,
    ProviderRequest,
    ReadOnlySecret,
    SecretBuffer,
    SecretBytes,
    WrappedKey,
)

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "conformance" / "envelope-v4.0-corpus.json"
FORMAT = "cryptography-suite-conformance/1"
PROVIDER_ID = "test.interop"
WRAPPING_ALGORITHM = "test-aes256gcm-binding-sha256"
SEED = b"cryptography-suite/v4 conformance corpus 1"
TEXTS = [
    "acme",
    "invoice-archive",
    "café",
    "café",
    "שלום",
    "سلام",
    "\U0001f510 vault",
    "",
]
KEYS = ["tenant", "purpose", "region", "shard", "étape", "état"]


class Deterministic:
    """A reproducible random source: SHAKE-256 over a seed and a counter."""

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._counter = 0

    def randbytes(self, count: int) -> bytes:
        self._counter += 1
        block = self._seed + self._counter.to_bytes(8, "big")
        return hashlib.shake_256(block).digest(count)

    token_bytes = randbytes

    def token_hex(self, count: int) -> str:
        return self.randbytes(count).hex()

    def randrange(self, start: int, stop: int | None = None) -> int:
        if stop is None:
            start, stop = 0, start
        return start + int.from_bytes(self.randbytes(8), "big") % (stop - start)

    def random(self) -> float:
        return int.from_bytes(self.randbytes(8), "big") / 2**64

    def choice(self, items: list[Any]) -> Any:
        return items[self.randrange(len(items))]

    def sample(self, items: list[Any], count: int) -> list[Any]:
        pool = list(items)
        return [pool.pop(self.randrange(len(pool))) for _ in range(count)]


class CorpusProvider:
    """The corpus test provider: AES-256-GCM under published KEKs."""

    provider_id = PROVIDER_ID

    def __init__(
        self, keks: dict[str, bytes], nonces: Deterministic | None = None
    ) -> None:
        self._keks = keks
        self._nonces = nonces or Deterministic(b"unused")

    def describe_key(self, key: KeyRef, *, request: ProviderRequest) -> KeyDescription:
        del request
        version = key.version or "1"
        if f"{key.key_id}/{version}" not in self._keks:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        return KeyDescription(
            key=KeyRef(PROVIDER_ID, key.key_id, version),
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
        del request
        kek = self._keks[f"{key.key_id}/{key.version}"]
        nonce = self._nonces.randbytes(12)
        view = data_key.readonly_view()
        try:
            sealed = AESGCM(kek).encrypt(
                nonce, bytes(view), hashlib.sha256(binding).digest()
            )
        finally:
            view.release()
        return WrappedKey(
            PROVIDER_ID,
            key.key_id,
            str(key.version),
            WRAPPING_ALGORITHM,
            nonce + sealed,
            {},
        )

    def unwrap_data_key(
        self,
        wrapped_key: WrappedKey,
        *,
        binding: bytes,
        request: ProviderRequest,
    ) -> SecretBuffer:
        del request
        if wrapped_key.wrapping_algorithm != WRAPPING_ALGORITHM:
            raise ProviderError(ErrorCode.CAPABILITY_UNSUPPORTED)
        kek = self._keks.get(f"{wrapped_key.key_id}/{wrapped_key.version}")
        if kek is None:
            raise ProviderError(ErrorCode.KEY_NOT_FOUND)
        opaque = wrapped_key.opaque_bytes
        try:
            plaintext = AESGCM(kek).decrypt(
                opaque[:12], opaque[12:], hashlib.sha256(binding).digest()
            )
        except InvalidTag:
            raise AuthenticationError() from None
        return SecretBytes(plaintext)

    def health_check(self, *, request: ProviderRequest) -> ProviderHealth:
        del request
        return ProviderHealth(
            provider_id=PROVIDER_ID,
            status=ProviderHealthStatus.HEALTHY,
            observed_at=datetime.now(UTC),
        )


class _Sink:
    max_write_size = 1 << 20

    def __init__(self) -> None:
        self.data = bytearray()
        self.committed: bytes | None = None

    def write(self, chunk: bytes) -> None:
        self.data += chunk

    def commit(self) -> None:
        self.committed = bytes(self.data)

    def abort(self) -> None:
        self.data.clear()


def _context(pairs: list[list[Any]]) -> EncryptionContext:
    values: dict[str, str | bytes] = {}
    for key, value in pairs:
        values[key] = (
            value["text"] if "text" in value else bytes.fromhex(value["bytes"])
        )
    return EncryptionContext(values)


def _reader(keks: dict[str, bytes]) -> Protector:
    # The reader trusts every key the corpus publishes, at any version, and
    # nothing else (RFC-0031); recipients naming other keys are skipped.
    trusted = [
        KeyRef(PROVIDER_ID, key_id)
        for key_id in dict.fromkeys(name.split("/")[0] for name in keks)
    ]
    return Protector(
        provider=CorpusProvider(keks),
        policy=Policy(),
        primary_key=trusted[0],
        decryption_keys=trusted[1:],
    )


def _outcome(
    reader: Protector, envelope: bytes, pairs: list[list[Any]]
) -> dict[str, Any]:
    try:
        plaintext = reader.open(envelope, context=_context(pairs))
    except CryptographySuiteError as error:
        return {"ok": False, "code": error.code.value}
    return {"ok": True, "plaintext_hex": plaintext.hex()}


def _keks(corpus: dict[str, Any]) -> dict[str, bytes]:
    return {name: bytes.fromhex(value) for name, value in corpus["keks"].items()}


# ---------------------------------------------------------------------------
# Generation


def _random_context(rng: Deterministic) -> list[list[Any]]:
    chosen: list[str] = []
    for key in rng.sample(KEYS, rng.randrange(0, 4)):
        if unicodedata.normalize("NFC", key) not in {
            unicodedata.normalize("NFC", item) for item in chosen
        }:
            chosen.append(key)
    return [
        [key, {"bytes": rng.randbytes(rng.randrange(0, 6)).hex()}]
        if rng.random() < 0.3
        else [key, {"text": rng.choice(TEXTS)}]
        for key in chosen
    ]


def generate(base_envelopes: int = 40) -> dict[str, Any]:
    namespace = vars(protector_module)
    original = namespace["secrets"]
    # Data keys and message identifiers come from the seeded stream too.
    namespace["secrets"] = Deterministic(SEED + b"/protector")
    try:
        return _generate(base_envelopes)
    finally:
        namespace["secrets"] = original


def _generate(base_envelopes: int) -> dict[str, Any]:
    rng = Deterministic(SEED + b"/choices")
    keks = {f"key-{index}/{index + 1}": rng.randbytes(32) for index in range(3)}
    provider = CorpusProvider(keks, Deterministic(SEED + b"/nonces"))
    references = [
        KeyRef(PROVIDER_ID, f"key-{index}", str(index + 1)) for index in range(3)
    ]
    reader = _reader(keks)
    cases: list[dict[str, Any]] = []

    def add(description: str, envelope: bytes, pairs: list[list[Any]]) -> None:
        cases.append(
            {
                "id": f"c{len(cases) + 1:04d}",
                "description": description,
                "envelope_hex": envelope.hex(),
                "context": pairs,
                "expected": _outcome(reader, envelope, pairs),
            }
        )

    first: bytes | None = None
    for _ in range(base_envelopes):
        chunk = rng.choice([1, 2, 3, 7, 16, 64, 256])
        size = rng.choice([0, 1, chunk, chunk + 1, rng.randrange(0, 400)])
        order = rng.sample(references, rng.randrange(1, 4))
        protector = Protector(
            provider=provider,
            policy=Policy(chunk_size=chunk, max_chunk_size=1024),
            primary_key=order[0],
            additional_keys=order[1:],
        )
        plaintext = rng.randbytes(size)
        pairs = _random_context(rng)
        streaming = rng.random() < 0.5
        if streaming:
            sink = _Sink()
            protector.seal_stream(io.BytesIO(plaintext), sink, context=_context(pairs))
            assert sink.committed is not None
            envelope = sink.committed
        else:
            envelope = protector.seal(plaintext, context=_context(pairs)).data
        first = first or envelope
        profile = "streaming" if streaming else "one-shot"
        label = (
            f"{profile}, {size} bytes in {chunk}-byte records, {len(order)} recipients"
        )
        add(f"valid: {label}", envelope, pairs)
        for _ in range(2):
            tampered = bytearray(envelope)
            position = rng.randrange(len(tampered))
            tampered[position] ^= 1 << rng.randrange(8)
            add(f"bit flip at byte {position}: {label}", bytes(tampered), pairs)
        cut = rng.randrange(len(envelope))
        add(f"truncated to {cut} bytes: {label}", envelope[:cut], pairs)
        add(f"extended: {label}", envelope + rng.randbytes(rng.randrange(1, 4)), pairs)
        add(
            f"wrong context: {label}", envelope, [*pairs, ["unexpected", {"text": "x"}]]
        )

    assert first is not None
    for description, position, value in (
        ("wrong magic", 0, 0x88),
        ("unsupported major version", 4, 5),
        ("modified minor version: parsed, but the preamble is protected", 5, 7),
        ("unknown profile", 6, 9),
        ("nonzero flags", 7, 1),
        ("empty header length", 11, 0),
    ):
        altered = bytearray(first)
        altered[position] = value
        add(description, bytes(altered), cases[0]["context"])
    add("empty input", b"", [])
    add("preamble only", first[:16], cases[0]["context"])
    return {
        "format": FORMAT,
        "specification": "docs/v4/spec/envelope-format.md (format v4.0)",
        "test_provider": {
            "provider_id": PROVIDER_ID,
            "wrapping_algorithm": WRAPPING_ALGORITHM,
            "wrapped_key": "nonce (12 bytes) || AES-256-GCM(KEK, nonce, data key)",
            "additional_data": "SHA-256(protected bytes)",
            "keks": "keks[key_id + '/' + key_version]",
            "unknown_algorithm": "CAPABILITY_UNSUPPORTED",
            "unknown_key": "KEY_NOT_FOUND",
            "other_providers": "skipped",
        },
        "keks": {name: value.hex() for name, value in keks.items()},
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# Running


def python_adapter(corpus_path: Path) -> list[dict[str, Any]]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    reader = _reader(_keks(corpus))
    return [
        _outcome(reader, bytes.fromhex(case["envelope_hex"]), case["context"])
        for case in corpus["cases"]
    ]


def compare(corpus: dict[str, Any], outcomes: object) -> list[dict[str, Any]]:
    """Mismatches between the expected outcomes and an adapter's."""
    cases = corpus["cases"]
    if not isinstance(outcomes, list) or len(outcomes) != len(cases):
        return [{"id": "*", "problem": "the adapter must print one outcome per case"}]
    return [
        {
            "id": case["id"],
            "description": case["description"],
            "expected": case["expected"],
            "actual": actual,
        }
        for case, actual in zip(cases, outcomes, strict=True)
        if actual != case["expected"]
    ]


def _report(corpus: dict[str, Any], mismatches: list[dict[str, Any]]) -> int:
    total = len(corpus["cases"])
    print(f"{total - len(mismatches)}/{total} cases agree with the specification")
    for mismatch in mismatches[:20]:
        print(json.dumps(mismatch, ensure_ascii=False))
    return 0 if not mismatches else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="run the reference reader on the corpus")
    run = commands.add_parser("run", help="run an adapter command on the corpus")
    run.add_argument("adapter", nargs=argparse.REMAINDER)
    adapter = commands.add_parser("python-adapter", help="the reference adapter")
    adapter.add_argument("corpus", type=Path)
    generate_parser = commands.add_parser("generate", help="rewrite the corpus")
    generate_parser.add_argument("--force", action="store_true")
    generate_parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args(argv)

    if arguments.command == "python-adapter":
        print(json.dumps(python_adapter(arguments.corpus)))
        return 0
    if arguments.command == "generate":
        text = json.dumps(generate(), indent=1, ensure_ascii=False) + "\n"
        if arguments.check:
            current = CORPUS.read_text(encoding="utf-8") if CORPUS.exists() else ""
            if current != text:
                print("the conformance corpus is stale", file=sys.stderr)
                return 1
            print("The conformance corpus is current.")
            return 0
        if CORPUS.exists() and not arguments.force:
            print("the corpus exists; pass --force to replace it", file=sys.stderr)
            return 1
        CORPUS.parent.mkdir(parents=True, exist_ok=True)
        CORPUS.write_text(text, encoding="utf-8", newline="\n")
        print(CORPUS.relative_to(ROOT))
        return 0
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    if arguments.command == "check":
        return _report(corpus, compare(corpus, python_adapter(CORPUS)))
    command = [part for part in arguments.adapter if part != "--"]
    if not command:
        parser.error("run needs an adapter command")
    result = subprocess.run(  # noqa: S603 - the operator's own adapter command
        [*command, str(CORPUS)], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        print(result.stderr[-4000:], file=sys.stderr)
        return 1
    return _report(corpus, compare(corpus, json.loads(result.stdout)))


if __name__ == "__main__":
    raise SystemExit(main())
