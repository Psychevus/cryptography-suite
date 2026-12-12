"""Verify the synthetic receipt using only pyca and the standard library.

The approving party supplies the SHA-256 of the signer and job separately.
Verification establishes the signed assertion and the two ciphertext hashes.
The private migration check is a different test, requiring all three keys.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

DOMAIN = b"cryptography-suite research / v4 migration receipt / 1\x00"
# The verifier pins the demonstration policy independently of the SDK.
POLICY = "cs-policy-v1:bRD08wAdXl-CbPQ3p18pxQyl-7YDVjxrjYZG3NwWTJA"


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous evidence fields")
    return result


def verify(raw: bytes, signer_sha256: str, job: str) -> None:
    if len(raw) > 32768:
        raise ValueError("outside the synthetic evidence size limit")
    bundle = json.loads(raw, object_pairs_hook=_unique)
    if (
        type(bundle) is not dict
        or set(bundle)
        != {
            "verification_key",
            "signature",
            "statement",
            "source",
            "target",
        }
        or not all(isinstance(value, str) for value in bundle.values())
    ):
        raise ValueError("unexpected evidence fields")
    key, signature, message, source, target = (
        base64.b64decode(bundle[field], validate=True)
        for field in ("verification_key", "signature", "statement", "source", "target")
    )
    if hashlib.sha256(key).hexdigest() != signer_sha256:
        raise ValueError("untrusted signer")
    ed25519.Ed25519PublicKey.from_public_bytes(key[:32]).verify(signature[:64], message)
    mldsa.MLDSA65PublicKey.from_public_bytes(key[32:]).verify(
        signature[64:], message, b"cryptography-suite/v4 audit chain"
    )
    if not message.startswith(DOMAIN):
        raise ValueError("wrong signature domain")
    claims = json.loads(message[len(DOMAIN) :], object_pairs_hook=_unique)
    if not isinstance(claims, dict) or claims.get("job") != job:
        raise ValueError("unexpected generation")
    if claims.get("policy") != POLICY:
        raise ValueError("unexpected policy")
    for role, ciphertext in (("source", source), ("target", target)):
        if hashlib.sha256(ciphertext).hexdigest() != claims.get(f"{role}_sha256"):
            raise ValueError(f"{role} digest mismatch")
    if claims.get("result") != "distinct-dek-and-equal-plaintext-via-both-recipients":
        raise ValueError("unexpected assertion")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--job", required=True)
    args = parser.parse_args()
    with args.bundle.open("rb") as stream:
        verify(stream.read(32769), args.signer_sha256, args.job)
    print("Both signatures, job and ciphertext digests verified.")
