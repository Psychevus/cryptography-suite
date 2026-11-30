"""RFC 9180 single-shot HPKE as COSE-HPKE uses it.

* Known answers: the CFRG test vectors for every (KEM, KDF, AEAD) triple
  COSE-HPKE registers, in the base and PSK modes, pinned and checksummed
  (``tests/vectors/hpke``), down to the shared secret, key, and nonce.
* Differential: every KEM pyca/cryptography's HPKE implements (P-256,
  P-384, P-521, X25519) with every KDF and AEAD, sealed by one
  implementation and opened by the other. P-384 has no CFRG vectors, so this
  is its known-answer substitute.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, cast

import pytest
from conftest import REPO_ROOT
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x448, x25519

from cryptography_suite.cose import _hpke
from cryptography_suite.errors import AuthenticationError

VECTORS = REPO_ROOT / "tests" / "vectors" / "hpke"
MANIFEST = json.loads((VECTORS / "MANIFEST.json").read_text(encoding="utf-8"))
KEMS = {
    k.kem_id: k for k in (_hpke.P256, _hpke.P384, _hpke.P521, _hpke.X25519, _hpke.X448)
}
KDFS = {k.kdf_id: k for k in (_hpke.HKDF_SHA256, _hpke.HKDF_SHA384, _hpke.HKDF_SHA512)}
AEADS = {
    a.aead_id: a
    for a in (_hpke.AES_128_GCM, _hpke.AES_256_GCM, _hpke.CHACHA20_POLY1305)
}


def _load() -> list[dict[str, Any]]:
    data = (VECTORS / "rfc9180-cose-suites.json").read_bytes()
    assert (
        hashlib.sha256(data).hexdigest()
        == MANIFEST["files"]["rfc9180-cose-suites.json"]
    )
    cases: list[dict[str, Any]] = json.loads(data)
    return cases


CASES = _load()


def _private(kem: _hpke.Kem, raw: bytes) -> _hpke.PrivateKey:
    if kem.curve is not None:
        return ec.derive_private_key(int.from_bytes(raw, "big"), kem.curve)
    if kem is _hpke.X25519:
        return x25519.X25519PrivateKey.from_private_bytes(raw)
    return x448.X448PrivateKey.from_private_bytes(raw)


def test_the_manifest_pins_the_selection() -> None:
    assert MANIFEST["source"] == "https://github.com/cfrg/draft-irtf-cfrg-hpke"
    assert len(MANIFEST["commit"]) == 40
    assert len(MANIFEST["upstream_sha256"]) == 64
    triples = {(c["kem_id"], c["kdf_id"], c["aead_id"]) for c in CASES}
    # Seven of the eight COSE-HPKE triples (none upstream uses P-384), in
    # both modes.
    assert len(triples) == 7 and len(CASES) == 14
    assert {c["mode"] for c in CASES} == {_hpke.MODE_BASE, _hpke.MODE_PSK}


@pytest.mark.parametrize(
    "case",
    CASES,
    ids=[
        f"mode{c['mode']}-kem{c['kem_id']:04x}-kdf{c['kdf_id']}-aead{c['aead_id']}"
        for c in CASES
    ],
)
def test_rfc_9180_known_answers(case: dict[str, Any]) -> None:
    kem, kdf, aead = KEMS[case["kem_id"]], KDFS[case["kdf_id"]], AEADS[case["aead_id"]]
    suite = _hpke.Suite(kem, kdf, aead)
    raw = {
        name: bytes.fromhex(value) for name, value in case.items() if type(value) is str
    }
    encryption = {k: bytes.fromhex(v) for k, v in case["encryption"].items()}
    psk, psk_id = raw.get("psk", b""), raw.get("psk_id", b"")
    assert (case["mode"] == _hpke.MODE_PSK) is bool(psk)
    recipient = _private(kem, raw["skRm"])
    ephemeral = _private(kem, raw["skEm"])
    assert _hpke.serialize_public_key(recipient.public_key()) == raw["pkRm"]
    assert _hpke.serialize_public_key(ephemeral.public_key()) == raw["pkEm"]

    # Intermediate values: the KEM shared secret, then the key schedule.
    shared = _hpke._shared_secret(
        kem, _hpke._dh(ephemeral, recipient.public_key()), raw["enc"] + raw["pkRm"]
    )
    assert shared == raw["shared_secret"]
    key, nonce = _hpke._key_schedule(kem, kdf, aead, shared, raw["info"], psk, psk_id)
    assert (key, nonce) == (raw["key"], raw["base_nonce"])
    assert encryption["nonce"] == raw["base_nonce"]

    enc, ciphertext = suite.seal(
        recipient.public_key(),
        encryption["pt"],
        info=raw["info"],
        aad=encryption["aad"],
        psk=psk,
        psk_id=psk_id,
        ephemeral=ephemeral,
    )
    assert (enc, ciphertext) == (raw["enc"], encryption["ct"])
    opened = suite.open(
        recipient,
        enc,
        ciphertext,
        info=raw["info"],
        aad=encryption["aad"],
        psk=psk,
        psk_id=psk_id,
    )
    assert opened == encryption["pt"]


PYCA_KEMS = {
    _hpke.P256: hpke.KEM.P256,
    _hpke.P384: hpke.KEM.P384,
    _hpke.P521: hpke.KEM.P521,
    _hpke.X25519: hpke.KEM.X25519,
}
PYCA_KDFS = {
    _hpke.HKDF_SHA256: hpke.KDF.HKDF_SHA256,
    _hpke.HKDF_SHA384: hpke.KDF.HKDF_SHA384,
    _hpke.HKDF_SHA512: hpke.KDF.HKDF_SHA512,
}
PYCA_AEADS = {
    _hpke.AES_128_GCM: hpke.AEAD.AES_128_GCM,
    _hpke.AES_256_GCM: hpke.AEAD.AES_256_GCM,
    _hpke.CHACHA20_POLY1305: hpke.AEAD.CHACHA20_POLY1305,
}
COMBINATIONS = [
    (kem, kdf, aead) for kem in PYCA_KEMS for kdf in PYCA_KDFS for aead in PYCA_AEADS
]


@pytest.mark.parametrize(
    ("kem", "kdf", "aead"),
    COMBINATIONS,
    ids=[f"{k.kem_id:04x}-{d.kdf_id}-{a.aead_id}" for k, d, a in COMBINATIONS],
)
def test_agrees_with_pyca_hpke(
    kem: _hpke.Kem, kdf: _hpke.Kdf, aead: _hpke.Aead
) -> None:
    ours = _hpke.Suite(kem, kdf, aead)
    theirs = hpke.Suite(PYCA_KEMS[kem], PYCA_KDFS[kdf], PYCA_AEADS[aead])
    private = _hpke.generate_private_key(kem)
    public = private.public_key()
    # pyca/cryptography's stubs omit X448, which it does not implement here.
    pyca_private, pyca_public = cast(Any, private), cast(Any, public)
    info, plaintext = os.urandom(11), os.urandom(45)

    enc, ciphertext = ours.seal(public, plaintext, info=info, aad=b"")
    assert theirs.decrypt(enc + ciphertext, pyca_private, info=info) == plaintext
    sealed = theirs.encrypt(plaintext, pyca_public, info=info)
    split = kem.public_length
    assert ours.open(private, sealed[:split], sealed[split:], info=info, aad=b"") == (
        plaintext
    )

    # pyca/cryptography keeps its additional-data entry points private; use
    # them as an oracle when this build has them.
    encrypt_with_aad = getattr(rust_openssl.hpke, "_encrypt_with_aad", None)
    decrypt_with_aad = getattr(rust_openssl.hpke, "_decrypt_with_aad", None)
    if encrypt_with_aad is not None and decrypt_with_aad is not None:
        aad = os.urandom(23)
        enc, ciphertext = ours.seal(public, plaintext, info=info, aad=aad)
        assert decrypt_with_aad(theirs, enc + ciphertext, private, info, aad) == (
            plaintext
        )
        sealed = encrypt_with_aad(theirs, plaintext, public, info, aad)
        assert ours.open(
            private, sealed[:split], sealed[split:], info=info, aad=aad
        ) == (plaintext)


SUITE = _hpke.Suite(_hpke.P256, _hpke.HKDF_SHA256, _hpke.AES_128_GCM)


def test_open_fails_closed() -> None:
    private = _hpke.generate_private_key(_hpke.P256)
    enc, ciphertext = SUITE.seal(private.public_key(), b"m", info=b"i", aad=b"a")
    good = {"info": b"i", "aad": b"a"}
    assert SUITE.open(private, enc, ciphertext, **good) == b"m"
    attempts: list[tuple[bytes, bytes, dict[str, bytes]]] = [
        (enc, ciphertext, {"info": b"j", "aad": b"a"}),
        (enc, ciphertext, {"info": b"i", "aad": b"b"}),
        (enc, ciphertext, {**good, "psk": bytes(32), "psk_id": b"x"}),
        (enc, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), good),
        (enc[:-1], ciphertext, good),  # wrong length
        (b"\x02" + enc[1:], ciphertext, good),  # not an uncompressed point
        (b"\x04" + bytes(64), ciphertext, good),  # not on the curve
    ]
    for bad_enc, bad_ciphertext, inputs in attempts:
        with pytest.raises(AuthenticationError):
            SUITE.open(private, bad_enc, bad_ciphertext, **inputs)
    other = _hpke.generate_private_key(_hpke.P256)
    with pytest.raises(AuthenticationError):
        SUITE.open(other, enc, ciphertext, **good)


@pytest.mark.parametrize("kem", [_hpke.X25519, _hpke.X448], ids=["x25519", "x448"])
def test_an_all_zero_shared_secret_is_refused(kem: _hpke.Kem) -> None:
    suite = _hpke.Suite(kem, _hpke.HKDF_SHA256, _hpke.AES_128_GCM)
    private = _hpke.generate_private_key(kem)
    with pytest.raises(AuthenticationError):
        suite.open(private, bytes(kem.public_length), bytes(32), info=b"", aad=b"")


def test_keys_must_belong_to_the_suite() -> None:
    p384 = _hpke.generate_private_key(_hpke.P384)
    for key in (p384, p384.public_key(), ed25519.Ed25519PrivateKey.generate()):
        assert not _hpke.P256.owns(key)
    assert _hpke.X448.owns(x448.X448PrivateKey.generate())
    assert not _hpke.X448.owns(x25519.X25519PrivateKey.generate())
    with pytest.raises(TypeError):
        SUITE.seal(p384.public_key(), b"", info=b"", aad=b"")
    with pytest.raises(TypeError):
        SUITE.open(p384, bytes(65), b"", info=b"", aad=b"")


@pytest.mark.parametrize("kem", list(KEMS.values()), ids=lambda k: f"{k.kem_id:04x}")
def test_generated_keys_round_trip(kem: _hpke.Kem) -> None:
    private = _hpke.generate_private_key(kem)
    assert kem.owns(private) and kem.owns(private.public_key())
    encoded = _hpke.serialize_public_key(private.public_key())
    assert len(encoded) == kem.public_length
    assert _hpke.serialize_public_key(_hpke.deserialize_public_key(kem, encoded)) == (
        encoded
    )


def test_psk_inputs_follow_rfc_9180() -> None:
    assert _hpke.check_psk(None, None) == (b"", b"")
    assert _hpke.check_psk(bytes(32), b"id") == (bytes(32), b"id")
    for psk, psk_id in (
        (bytes(32), None),
        (None, b"id"),
        (bytes(31), b"id"),
        (bytes(32), b""),
    ):
        with pytest.raises(ValueError):
            _hpke.check_psk(psk, psk_id)
