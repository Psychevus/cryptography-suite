"""Project Wycheproof against every primitive the SDK uses, as it uses it.

The vectors are pinned at an exact C2SP/wycheproof commit with SHA-256
checksums (``tests/vectors/wycheproof/MANIFEST.json``; refresh with
``tools/update_wycheproof.py``). Each case is run through the same
pyca/cryptography call, with the same parameters, that the SDK makes:

* ``valid`` cases must succeed and match exactly;
* ``invalid`` cases must be rejected;
* ``acceptable`` cases may be rejected, and must match if they are not.

This checks the cryptographic backend the SDK actually runs on (version and
build), not just pyca/cryptography's own CI configuration.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from collections.abc import Callable, Iterator
from functools import cache
from typing import Any

import pytest
from conftest import REPO_ROOT
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VECTORS = REPO_ROOT / "tests" / "vectors" / "wycheproof"
MANIFEST = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
REJECTED = (ValueError, InvalidTag, InvalidSignature, TypeError)


@cache
def _load(name: str) -> dict[str, Any]:
    data = gzip.decompress((VECTORS / f"{name}.gz").read_bytes())
    assert hashlib.sha256(data).hexdigest() == MANIFEST["files"][name], name
    document: dict[str, Any] = json.loads(data)
    return document


def _cases(name: str) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for group in _load(name)["testGroups"]:
        for case in group["tests"]:
            yield group, case


def _judge(case: dict[str, Any], attempt: Callable[[], bool]) -> str:
    """Run ``attempt`` (True = produced the expected output) for a verdict."""
    try:
        matched = attempt()
    except REJECTED:
        matched = None
    result = case["result"]
    label = f"tcId {case['tcId']} ({result}, {case.get('comment', '')})"
    if result == "valid":
        assert matched is True, label
    elif result == "invalid":
        assert matched is not True, label
    else:
        assert matched in (True, None), label
    return str(result)


def _run(
    name: str,
    check: Callable[[dict[str, Any], dict[str, Any]], Callable[[], bool] | None],
) -> dict[str, int]:
    counts = {"valid": 0, "invalid": 0, "acceptable": 0}
    for group, case in _cases(name):
        attempt = check(group, case)
        if attempt is not None:
            counts[_judge(case, attempt)] += 1
    return counts


def test_the_manifest_pins_every_file() -> None:
    assert MANIFEST["source"] == "https://github.com/C2SP/wycheproof"
    assert len(MANIFEST["commit"]) == 40
    assert sorted(path.name for path in VECTORS.glob("*.gz")) == sorted(
        f"{name}.gz" for name in MANIFEST["files"]
    )
    for name in MANIFEST["files"]:
        assert _load(name)["numberOfTests"] > 0


def test_aes_256_gcm_with_96_bit_nonces() -> None:
    """Records and every provider wrap: AES-256-GCM, 12-byte nonce, 16-byte tag."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool] | None:
        if (group["keySize"], group["ivSize"], group["tagSize"]) != (256, 96, 128):
            return None
        key, nonce, aad = (bytes.fromhex(case[k]) for k in ("key", "iv", "aad"))
        message = bytes.fromhex(case["msg"])
        sealed = bytes.fromhex(case["ct"] + case["tag"])

        def attempt() -> bool:
            opened = AESGCM(key).decrypt(nonce, sealed, aad)
            return (
                opened == message and AESGCM(key).encrypt(nonce, message, aad) == sealed
            )

        return attempt

    counts = _run("aes_gcm_test.json", check)
    assert counts["valid"] >= 20 and counts["invalid"] >= 10, counts


@pytest.mark.parametrize(
    ("name", "algorithm"),
    [
        ("hkdf_sha256_test.json", hashes.SHA256()),
        ("hkdf_sha512_test.json", hashes.SHA512()),
    ],
    ids=["sha256", "sha512"],
)
def test_hkdf(name: str, algorithm: hashes.HashAlgorithm) -> None:
    """The suite-1 key schedule (SHA-512) and hierarchical/HPKE wraps (SHA-256)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            derived = HKDF(
                algorithm=algorithm,
                length=case["size"],
                salt=bytes.fromhex(case["salt"]) or None,
                info=bytes.fromhex(case["info"]),
            ).derive(bytes.fromhex(case["ikm"]))
            return bool(derived.hex() == case["okm"])

        return attempt

    counts = _run(name, check)
    assert counts["valid"] >= 50, counts


def test_hmac_sha256() -> None:
    """Context commitments and recipient-manifest MACs (full 32-byte tags)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            mac = hmac.HMAC(bytes.fromhex(case["key"]), hashes.SHA256())
            mac.update(bytes.fromhex(case["msg"]))
            tag = mac.finalize()
            return tag[: group["tagSize"] // 8] == bytes.fromhex(case["tag"])

        return attempt

    counts = _run("hmac_sha256_test.json", check)
    assert counts["valid"] >= 30 and counts["invalid"] >= 30, counts


def test_x25519() -> None:
    """HPKE DHKEM(X25519) and the X-Wing classical half."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            private = x25519.X25519PrivateKey.from_private_bytes(
                bytes.fromhex(case["private"])
            )
            peer = x25519.X25519PublicKey.from_public_bytes(
                bytes.fromhex(case["public"])
            )
            return bool(private.exchange(peer).hex() == case["shared"])

        return attempt

    counts = _run("x25519_test.json", check)
    assert counts["valid"] >= 100, counts


def test_ecdh_p384_uncompressed_points() -> None:
    """HPKE DHKEM(P-384) and the ML-KEM-1024 + P-384 classical half."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            private = ec.derive_private_key(int(case["private"], 16), ec.SECP384R1())
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP384R1(), bytes.fromhex(case["public"])
            )
            return bool(private.exchange(ec.ECDH(), peer).hex() == case["shared"])

        return attempt

    counts = _run("ecdh_secp384r1_ecpoint_test.json", check)
    assert counts["valid"] >= 100 and counts["invalid"] >= 10, counts


def test_ed25519() -> None:
    """The classical signature of the audit chain (RFC-0014, RFC-0020)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            key = ed25519.Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(group["publicKey"]["pk"])
            )
            key.verify(bytes.fromhex(case["sig"]), bytes.fromhex(case["msg"]))
            return True

        return attempt

    counts = _run("ed25519_test.json", check)
    assert counts["valid"] >= 50 and counts["invalid"] >= 50, counts


def test_rsa_oaep_sha256() -> None:
    """Azure Key Vault wraps (RSA-OAEP-256, verified locally by the SDK path)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            key = serialization.load_der_private_key(
                bytes.fromhex(group["privateKeyPkcs8"]), password=None
            )
            assert isinstance(key, rsa.RSAPrivateKey)
            label = bytes.fromhex(case["label"])
            opened = key.decrypt(
                bytes.fromhex(case["ct"]),
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=label or None,
                ),
            )
            return bool(opened.hex() == case["msg"])

        return attempt

    counts = _run("rsa_oaep_2048_sha256_mgf1sha256_test.json", check)
    assert counts["valid"] >= 10 and counts["invalid"] >= 10, counts


requires_ml_kem = pytest.mark.skipif(not backend.mlkem_supported(), reason="no ML-KEM")


@requires_ml_kem
@pytest.mark.parametrize(
    ("name", "key_type"),
    [
        ("mlkem_768_test.json", mlkem.MLKEM768PrivateKey),
        ("mlkem_1024_test.json", mlkem.MLKEM1024PrivateKey),
    ],
    ids=["768", "1024"],
)
def test_ml_kem(name: str, key_type: Any) -> None:
    """Hybrid HPKE recipients (RFC-0017) and Cloud KMS ML-KEM keys (RFC-0022)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            private = key_type.from_seed_bytes(bytes.fromhex(case["seed"]))
            if private.public_key().public_bytes_raw().hex() != case["ek"]:
                return False
            return bool(
                private.decapsulate(bytes.fromhex(case["c"])).hex() == case["K"]
            )

        return attempt

    counts = _run(name, check)
    assert counts["valid"] >= 100 and counts["invalid"] >= 10, counts


requires_ml_dsa = pytest.mark.skipif(not backend.mldsa_supported(), reason="no ML-DSA")


@requires_ml_dsa
def test_ml_dsa_65() -> None:
    """The post-quantum half of the hybrid audit chain (RFC-0020)."""

    def check(group: dict[str, Any], case: dict[str, Any]) -> Callable[[], bool]:
        def attempt() -> bool:
            key = mldsa.MLDSA65PublicKey.from_public_bytes(
                bytes.fromhex(group["publicKey"])
            )
            context = bytes.fromhex(case["ctx"]) if "ctx" in case else None
            key.verify(bytes.fromhex(case["sig"]), bytes.fromhex(case["msg"]), context)
            return True

        return attempt

    counts = _run("mldsa_65_verify_test.json", check)
    assert counts["valid"] >= 50 and counts["invalid"] >= 100, counts
