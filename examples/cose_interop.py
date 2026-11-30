"""COSE-HPKE messages and COSE_Key, for devices, wallets, and firmware.

python examples/cose_interop.py
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography_suite import cose


def main() -> None:
    # A P-384 key: the same kind the SDK's HPKE recipients use, so one key
    # can serve v4 envelopes and COSE-HPKE (HPKE-1) alike.
    device = ec.generate_private_key(ec.SECP384R1())
    published = cose.encode_key(
        device.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_1_KE, kid=b"meter-17"
    )

    # The sender reads the published COSE_Key and encrypts to it.
    recipient = cose.decode_key(published)
    assert isinstance(recipient.key, ec.EllipticCurvePublicKey)
    assert recipient.algorithm is cose.HpkeAlgorithm.HPKE_1_KE
    message = cose.encrypt(
        b'{"reading": 4711, "unit": "kWh"}',
        [cose.Recipient(recipient.key, recipient.algorithm, kid=recipient.kid)],
        external_aad=b"firmware-channel-v2",
    )

    # The device decrypts with its private key and the same external data.
    reading = cose.decrypt(
        message, device, kid=b"meter-17", external_aad=b"firmware-channel-v2"
    )
    assert reading == b'{"reading": 4711, "unit": "kWh"}'

    # One recipient, the ciphertext from HPKE itself: COSE_Encrypt0.
    compact = cose.encrypt0(
        b"ping", device.public_key(), algorithm=cose.HpkeAlgorithm.HPKE_1
    )
    assert cose.decrypt0(compact, device) == b"ping"
    print(f"COSE_Encrypt: {len(message)} bytes, COSE_Encrypt0: {len(compact)} bytes")
    print("cose interop: ok")


if __name__ == "__main__":
    main()
