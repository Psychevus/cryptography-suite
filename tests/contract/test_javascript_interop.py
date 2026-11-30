"""The independent JavaScript implementation agrees with the Python one.

``interop/javascript`` is a second implementation of envelope format v4.0,
written from the specification alone (the RFC-0010 release gate). These tests
run its own vector suite and then a differential test: Python seals random
envelopes (sizes, record sizes, both profiles, one to three recipients, and
contexts that need NFC normalization), tampers with them at random, and the
JavaScript reader must return the same plaintext or the same error code for
every one.
"""

from __future__ import annotations

import io
import json
import os
import random
import shutil
import subprocess
import unicodedata
from pathlib import Path

import pytest
from conftest import REPO_ROOT, property_examples
from fake_provider import FakeKeyProvider, MemorySink

from cryptography_suite import (
    CryptographySuiteError,
    EncryptionContext,
    KeyRef,
    Policy,
    Protector,
)

JS_ROOT = REPO_ROOT / "interop" / "javascript"
NODE = shutil.which("node")


def _node_major() -> int:
    if NODE is None:
        return 0
    output = subprocess.run(
        [NODE, "--version"], capture_output=True, text=True, check=True
    ).stdout
    return int(output.strip().lstrip("v").split(".")[0])


# CI sets CS_REQUIRE_NODE so that a missing Node.js fails the release gate
# instead of silently skipping it.
if _node_major() < 20 and os.environ.get("CS_REQUIRE_NODE") == "1":
    raise RuntimeError("Node.js 20 or newer is required (CS_REQUIRE_NODE=1)")
pytestmark = pytest.mark.skipif(
    _node_major() < 20, reason="Node.js 20 or newer is required"
)

TEXT_POOL = [
    "acme",
    "invoice-archive",
    "café",  # composed
    "café",  # decomposed: NFC turns it into the composed form
    "שלום",
    "سلام",
    "\U0001f510 vault",
    "",
]
KEY_POOL = ["tenant", "purpose", "region", "shard", "étape", "état"]


def _random_context(rng: random.Random) -> list[list[object]]:
    keys: list[str] = []
    for key in rng.sample(KEY_POOL, rng.randrange(0, 4)):
        normalized = unicodedata.normalize("NFC", key)
        if normalized not in {unicodedata.normalize("NFC", k) for k in keys}:
            keys.append(key)
    pairs: list[list[object]] = []
    for key in keys:
        if rng.random() < 0.3:
            pairs.append([key, {"bytes": rng.randbytes(rng.randrange(0, 6)).hex()}])
        else:
            pairs.append([key, {"text": rng.choice(TEXT_POOL)}])
    return pairs


def _python_context(pairs: list[list[object]]) -> EncryptionContext:
    values: dict[str, str | bytes] = {}
    for key, value in pairs:
        assert isinstance(key, str) and isinstance(value, dict)
        values[key] = (
            value["text"] if "text" in value else bytes.fromhex(value["bytes"])
        )
    return EncryptionContext(values)


def _python_outcome(
    protector: Protector, data: bytes, context: EncryptionContext, streaming: bool
) -> dict[str, object]:
    try:
        if streaming:
            sink = MemorySink()
            protector.open_stream(io.BytesIO(data), sink, context=context)
            assert sink.committed is not None
            plaintext = sink.committed
        else:
            plaintext = protector.open(data, context=context)
    except CryptographySuiteError as error:
        return {"ok": False, "code": error.code.value}
    return {"ok": True, "plaintext_hex": plaintext.hex()}


def test_the_javascript_reader_passes_the_published_vectors() -> None:
    assert NODE is not None
    # Name the files: the Node.js releases on CI read a bare directory
    # argument as a module path, and the helpers in test/ are not tests.
    tests = sorted(
        f"test/{path.name}" for path in (JS_ROOT / "test").glob("*.test.mjs")
    )
    assert len(tests) >= 3
    result = subprocess.run(
        [NODE, "--test", *tests],
        cwd=JS_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]


def test_python_and_javascript_agree_on_random_and_tampered_envelopes(
    tmp_path: Path,
) -> None:
    assert NODE is not None
    rng = random.Random(0x0C5E4)
    provider = FakeKeyProvider("test.interop")
    keys = [provider.add_key(f"key-{index}", str(index + 1)) for index in range(3)]
    keks = {
        f"{key.key_id}/{key.version}": provider._kek(key.key_id, str(key.version)).hex()
        for key in keys
    }
    cases: list[dict[str, object]] = []
    expected: list[dict[str, object]] = []
    for _ in range(property_examples(60)):
        chunk = rng.choice([1, 2, 3, 7, 16, 64, 256])
        recipients = rng.randrange(1, 4)
        protector = Protector(
            providers=[provider],
            policy=Policy(chunk_size=chunk, max_chunk_size=1024),
            primary_key=keys[0],
            additional_keys=[
                KeyRef(key.provider_id, key.key_id) for key in keys[1:recipients]
            ],
        )
        plaintext = rng.randbytes(
            rng.choice([0, 1, chunk, chunk + 1, rng.randrange(0, 700)])
        )
        pairs = _random_context(rng)
        context = _python_context(pairs)
        streaming = rng.random() < 0.5
        if streaming:
            sink = MemorySink()
            protector.seal_stream(io.BytesIO(plaintext), sink, context=context)
            assert sink.committed is not None
            envelope = sink.committed
        else:
            envelope = protector.seal(plaintext, context=context).data

        variants = [envelope]
        for _ in range(2):
            tampered = bytearray(envelope)
            tampered[rng.randrange(len(tampered))] ^= 1 << rng.randrange(8)
            variants.append(bytes(tampered))
        variants.append(envelope[: rng.randrange(len(envelope))])
        variants.append(envelope + rng.randbytes(rng.randrange(1, 4)))
        # The JavaScript reader trusts exactly the keys this protector does:
        # the version-pinned primary and the unversioned additional keys.
        trusted = [[keys[0].provider_id, keys[0].key_id, keys[0].version]] + [
            [key.provider_id, key.key_id, None] for key in keys[1:recipients]
        ]
        for variant in variants:
            cases.append(
                {"envelope_hex": variant.hex(), "context": pairs, "trusted": trusted}
            )
            expected.append(_python_outcome(protector, variant, context, streaming))
        # A different context must fail the same way in both.
        other: list[list[object]] = [*pairs, ["unexpected", {"text": "value"}]]
        cases.append(
            {"envelope_hex": envelope.hex(), "context": other, "trusted": trusted}
        )
        expected.append(
            _python_outcome(protector, envelope, _python_context(other), streaming)
        )

    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"keks": keks, "cases": cases}), encoding="utf-8")
    run = subprocess.run(
        [NODE, str(JS_ROOT / "test" / "differential-runner.mjs"), str(path)],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert run.returncode == 0, run.stderr[-4000:]
    actual = json.loads(run.stdout)
    mismatches = [
        (index, expected[index], actual[index])
        for index in range(len(cases))
        if expected[index] != actual[index]
    ]
    assert mismatches == [], mismatches[:5]
    assert sum(1 for item in expected if item["ok"]) >= property_examples(60)
    assert sum(1 for item in expected if not item["ok"]) >= property_examples(60) * 3


def test_envelopes_sealed_in_javascript_open_in_python(tmp_path: Path) -> None:
    """The reverse direction: JavaScript seals, Python opens and verifies."""
    assert NODE is not None
    rng = random.Random(0x5EA1)
    provider = FakeKeyProvider("test.interop")
    keys = [provider.add_key(f"key-{index}", str(index + 1)) for index in range(3)]
    references = [f"{key.key_id}/{key.version}" for key in keys]
    keks = {
        reference: provider._kek(key.key_id, str(key.version)).hex()
        for reference, key in zip(references, keys, strict=True)
    }
    policy = Policy()
    cases: list[dict[str, object]] = []
    for _ in range(property_examples(60)):
        chunk = rng.choice([1, 2, 3, 7, 16, 64, 256, 1024])
        size = rng.choice([0, 1, chunk, chunk + 1, rng.randrange(0, 3000)])
        cases.append(
            {
                "plaintext_hex": rng.randbytes(size).hex(),
                "context": _random_context(rng),
                "chunk_size": chunk,
                "recipients": rng.sample(references, rng.randrange(1, 4)),
                "policy_id": policy.policy_id,
                "created_at": rng.choice([None, 1798761600, 253402300799]),
            }
        )
    path = tmp_path / "seal.json"
    path.write_text(json.dumps({"keks": keks, "cases": cases}), encoding="utf-8")
    run = subprocess.run(
        [NODE, str(JS_ROOT / "test" / "seal-runner.mjs"), str(path)],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert run.returncode == 0, run.stderr[-4000:]
    envelopes = [bytes.fromhex(item) for item in json.loads(run.stdout)]
    assert len(envelopes) == len(cases)
    for case, envelope in zip(cases, envelopes, strict=True):
        recipients = case["recipients"]
        assert isinstance(recipients, list)
        # Open through the last listed recipient only, so every position of
        # the recipient list is exercised.
        key_id, version = str(recipients[-1]).split("/")
        protector = Protector(
            provider=provider,
            policy=policy,
            primary_key=KeyRef("test.interop", key_id, version),
        )
        context_pairs = case["context"]
        assert isinstance(context_pairs, list)
        context = _python_context(context_pairs)
        assert protector.open(envelope, context=context).hex() == case["plaintext_hex"]
        metadata = protector.inspect(envelope)
        assert [key.key_id for key in metadata.recipients] == [
            str(item).split("/")[0] for item in recipients
        ]
        size = len(str(case["plaintext_hex"])) // 2
        case_chunk = case["chunk_size"]
        assert isinstance(case_chunk, int)
        assert metadata.chunk_count == max(1, -(-size // case_chunk))
        assert metadata.plaintext_size == size
        created = metadata.created_at
        assert (None if created is None else int(created.timestamp())) == case[
            "created_at"
        ]


def test_both_readers_hold_every_profile_to_the_plaintext_limit(
    tmp_path: Path,
) -> None:
    """RFC-0035 JS-3: the same limit, refused the same way, in both profiles."""
    assert NODE is not None
    provider = FakeKeyProvider("test.interop")
    key = provider.add_key("key-0", "1")
    keks = {"key-0/1": provider._kek("key-0", "1").hex()}
    sealer = Protector(
        providers=[provider],
        policy=Policy(chunk_size=16, max_chunk_size=1024),
        primary_key=key,
    )
    limit = 100
    reader = Protector(
        providers=[provider],
        policy=Policy(chunk_size=16, max_chunk_size=1024, max_plaintext_bytes=limit),
        primary_key=key,
    )
    trusted = [[key.provider_id, key.key_id, key.version]]
    cases: list[dict[str, object]] = []
    expected: list[dict[str, object]] = []
    for size in (limit - 1, limit, limit + 1, 3 * limit):
        for streaming in (False, True):
            plaintext = bytes(size)
            if streaming:
                sink = MemorySink()
                sealer.seal_stream(
                    io.BytesIO(plaintext), sink, context=EncryptionContext({})
                )
                assert sink.committed is not None
                envelope = sink.committed
            else:
                envelope = sealer.seal(plaintext, context=EncryptionContext({})).data
            cases.append(
                {
                    "envelope_hex": envelope.hex(),
                    "context": [],
                    "trusted": trusted,
                    "limits": {"maxPlaintextBytes": limit},
                }
            )
            # Python's one-shot open applies max_plaintext_bytes to both.
            expected.append(
                _python_outcome(reader, envelope, EncryptionContext({}), False)
            )
    path = tmp_path / "limits.json"
    path.write_text(json.dumps({"keks": keks, "cases": cases}), encoding="utf-8")
    run = subprocess.run(
        [NODE, str(JS_ROOT / "test" / "differential-runner.mjs"), str(path)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert run.returncode == 0, run.stderr[-4000:]
    assert json.loads(run.stdout) == expected
    assert [item.get("code") for item in expected].count("LIMIT_EXCEEDED") == 4
