#!/usr/bin/env python3
"""Generate the envelope v4.0 test vectors in docs/v4/spec/vectors/.

Every input (data key, message identifier, wrapped key bytes, timestamps) is
fixed, so the output is byte-for-byte reproducible. The vectors are built
directly from the normative construction in docs/v4/spec/envelope-format.md
with the package's codec and suite primitives, then checked by
tests/unit/test_envelope_vectors.py against both the Protector and an
independent decoder written only from the specification.

Usage:
    python tools/generate_envelope_vectors.py          # rewrite the file
    python tools/generate_envelope_vectors.py --check  # fail if it is stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "v4" / "spec" / "vectors" / "envelope-v4.0.json"


def _context_bytes(entries: list[list[Any]]) -> bytes:
    from cryptography_suite import EncryptionContext
    from cryptography_suite.context import canonical_context_bytes

    values: dict[str, str | bytes] = {}
    for key, value in entries:
        values[key] = (
            bytes.fromhex(value["bytes"]) if "bytes" in value else value["text"]
        )
    return canonical_context_bytes(EncryptionContext(values))


def build(case: dict[str, Any]) -> dict[str, Any]:
    from cryptography_suite.envelope import codec
    from cryptography_suite.envelope.suites import SUITE_1_ID, SuiteKeys

    dek = bytes.fromhex(case["dek_hex"])
    message_id = bytes.fromhex(case["message_id_hex"])
    plaintext = bytes.fromhex(case["plaintext_hex"])
    profile = (
        codec.PROFILE_ONE_SHOT
        if case["profile"] == "one-shot"
        else codec.PROFILE_STREAMING
    )
    context = _context_bytes(case["context"])
    with SuiteKeys(dek, message_id) as keys:
        header = codec.ProtectedHeader(
            profile=profile,
            suite_id=SUITE_1_ID,
            message_id=message_id,
            chunk_size=case["chunk_size"],
            key_commitment=keys.key_commitment,
            context_commitment=keys.context_commitment(context),
            policy_id=case["policy_id"],
            created_at=case.get("created_at"),
            plaintext_length=len(plaintext)
            if profile == codec.PROFILE_ONE_SHOT
            else None,
        )
        header_bytes = codec.encode_header(header)
        protected = codec.protected_bytes(profile, header_bytes)
        digest = codec.header_digest(protected)
        recipients = tuple(
            codec.Recipient(
                provider_id=item["provider_id"],
                key_id=item["key_id"],
                key_version=item["key_version"],
                wrapping_algorithm=item["wrapping_algorithm"],
                wrapped_dek=bytes.fromhex(item["wrapped_dek_hex"]),
            )
            for item in case["recipients"]
        )
        mac = keys.recipients_mac(digest, codec.encode_recipient_list(recipients))
        parts = [
            codec.assemble_prefix(
                protected, codec.encode_recipients_section(recipients, mac)
            )
        ]
        size = case["chunk_size"]
        chunks = [
            plaintext[offset : offset + size]
            for offset in range(0, len(plaintext), size)
        ] or [b""]
        for index, chunk in enumerate(chunks):
            final = index == len(chunks) - 1
            parts.append(
                codec.encode_record(
                    final, keys.seal_record(digest, index, final, chunk)
                )
            )
        material = bytes(keys._material)
    result = dict(case)
    result["envelope_hex"] = b"".join(parts).hex()
    result["intermediate"] = {
        "canonical_context_hex": context.hex(),
        "protected_bytes_hex": protected.hex(),
        "header_digest_hex": digest.hex(),
        "content_key_hex": material[0:32].hex(),
        "key_commitment_hex": material[32:64].hex(),
        "context_key_hex": material[64:96].hex(),
        "recipients_key_hex": material[96:128].hex(),
        "context_commitment_hex": header.context_commitment.hex(),
        "recipients_mac_hex": mac.hex(),
        "binding_sha256_hex": hashlib.sha256(protected).hexdigest(),
    }
    return result


def _hex(seed: str, length: int) -> str:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}/{counter}".encode()).digest()
        counter += 1
    return out[:length].hex()


def _recipient(case: str, key_id: str, version: str) -> dict[str, str]:
    return {
        "provider_id": "test.vector",
        "key_id": key_id,
        "key_version": version,
        "wrapping_algorithm": "test-opaque",
        "wrapped_dek_hex": _hex(f"wrapped/{case}/{key_id}/{version}", 60),
    }


POLICY_ID = "cs-policy-v1:vector-policy"

CASES: list[dict[str, Any]] = [
    {
        "name": "one-shot-empty",
        "profile": "one-shot",
        "dek_hex": _hex("dek/1", 32),
        "message_id_hex": _hex("message/1", 32),
        "chunk_size": 16,
        "policy_id": POLICY_ID,
        "context": [],
        "plaintext_hex": "",
        "recipients": [_recipient("one-shot-empty", "vector-key", "1")],
    },
    {
        "name": "one-shot-multi-record-with-context-and-time",
        "profile": "one-shot",
        "dek_hex": _hex("dek/2", 32),
        "message_id_hex": _hex("message/2", 32),
        "chunk_size": 16,
        "policy_id": POLICY_ID,
        "created_at": 1_798_761_600,
        "context": [
            ["tenant", {"text": "acme-corp"}],
            ["purpose", {"text": "invoice-archive"}],
            ["shard", {"bytes": "00ff10"}],
        ],
        "plaintext_hex": b"The quick brown fox jumps over 33".hex(),
        "recipients": [_recipient("one-shot-multi-record", "vector-key", "7")],
    },
    {
        "name": "streaming-exact-multiple",
        "profile": "streaming",
        "dek_hex": _hex("dek/3", 32),
        "message_id_hex": _hex("message/3", 32),
        "chunk_size": 8,
        "policy_id": POLICY_ID,
        "context": [["purpose", {"text": "backup"}]],
        "plaintext_hex": bytes(range(32)).hex(),
        "recipients": [_recipient("streaming", "vector-key", "1")],
    },
    {
        "name": "one-shot-two-recipients",
        "profile": "one-shot",
        "dek_hex": _hex("dek/4", 32),
        "message_id_hex": _hex("message/4", 32),
        "chunk_size": 64,
        "policy_id": POLICY_ID,
        "context": [["purpose", {"text": "shared"}]],
        "plaintext_hex": b"two recipients share one data key".hex(),
        "recipients": [
            _recipient("two", "vector-key", "1"),
            _recipient("two", "backup-key", "3"),
        ],
    },
]


def _negative(vectors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    base = next(
        v for v in vectors if v["name"] == "one-shot-multi-record-with-context-and-time"
    )
    envelope = bytes.fromhex(base["envelope_hex"])
    header_length = int.from_bytes(envelope[8:12], "big")
    recipients_length = int.from_bytes(envelope[12:16], "big")
    records_offset = 16 + header_length + recipients_length

    def flip(position: int) -> str:
        data = bytearray(envelope)
        data[position] ^= 0x01
        return data.hex()

    cases = [
        ("bad-magic", flip(0), base["context"], "FORMAT_INVALID"),
        (
            "unsupported-major",
            (envelope[:4] + b"\x05" + envelope[5:]).hex(),
            base["context"],
            "FORMAT_UNSUPPORTED",
        ),
        (
            "nonzero-flags",
            (envelope[:7] + b"\x01" + envelope[8:]).hex(),
            base["context"],
            "FORMAT_UNSUPPORTED",
        ),
        ("header-structure-corrupted", flip(16), base["context"], "FORMAT_INVALID"),
        (
            "header-value-modified",
            flip(16 + header_length - 1),
            base["context"],
            "AUTHENTICATION_FAILED",
        ),
        (
            "recipients-mac-flipped",
            flip(records_offset - 1),
            base["context"],
            "AUTHENTICATION_FAILED",
        ),
        (
            "record-tag-flipped",
            flip(len(envelope) - 1),
            base["context"],
            "AUTHENTICATION_FAILED",
        ),
        (
            "first-record-flagged-final",
            (
                envelope[:records_offset] + b"\x01" + envelope[records_offset + 1 :]
            ).hex(),
            base["context"],
            "AUTHENTICATION_FAILED",
        ),
        (
            "truncated-final-record",
            envelope[:-1].hex(),
            base["context"],
            "FORMAT_INVALID",
        ),
        ("trailing-byte", (envelope + b"\x00").hex(), base["context"], "TRAILING_DATA"),
        (
            "wrong-context",
            envelope.hex(),
            [
                ["tenant", {"text": "other-corp"}],
                ["purpose", {"text": "invoice-archive"}],
                ["shard", {"bytes": "00ff10"}],
            ],
            "CONTEXT_MISMATCH",
        ),
        (
            "missing-context-entry",
            envelope.hex(),
            base["context"][:2],
            "CONTEXT_MISMATCH",
        ),
    ]
    return [
        {
            "name": name,
            "base": base["name"],
            "envelope_hex": hexed,
            "context": context,
            "expected_error": error,
        }
        for name, hexed, context, error in cases
    ]


def generate() -> str:
    sys.path.insert(0, str(ROOT / "src"))
    vectors = [build(case) for case in CASES]
    document = {
        "description": (
            "cryptography-suite envelope v4.0 test vectors. All secret values are "
            "fixed test data derived from SHA-256 of labels and protect nothing. "
            "A conforming reader opens every vector and rejects every negative "
            "case with the listed error code, given a provider that returns "
            "dek_hex for each listed wrapped_dek_hex when the binding hashes to "
            "binding_sha256_hex."
        ),
        "format": "cryptography-suite-envelope",
        "version": "4.0",
        "suite": "CS4-AES256GCM-HKDF-SHA512-COMMIT",
        "vectors": vectors,
        "negative": _negative(vectors),
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    content = generate()
    if arguments.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != content:
            print(
                f"{OUTPUT.relative_to(ROOT)} is stale; regenerate it", file=sys.stderr
            )
            return 1
        print("Envelope vectors are current.")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(content, encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
