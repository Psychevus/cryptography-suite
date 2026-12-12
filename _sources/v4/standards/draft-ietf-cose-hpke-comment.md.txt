---
orphan: true
---

# Comment on draft-ietf-cose-hpke: the section 5.2 example IV

- **Status:** Draft, **not sent**. Nothing in this file has been posted to
  the IETF or to the draft's authors. Before it is sent: confirm the issue
  against the latest revision of the draft (an RFC Editor erratum applies
  only once the draft is published as an RFC), and have the maintainers
  approve the sender and the channel.
- **Channel:** the COSE working group list (cose@ietf.org) or an issue on
  the draft's repository, as the working group prefers.
- **Found by:** RFC-0030 (`tests/unit/test_cose.py`,
  `test_the_draft_key_encryption_example_recipient_is_exact`).

## Message

> **Subject:** draft-ietf-cose-hpke-27, section 5.2: the example's AES-GCM IV is 16 bytes
>
> In the COSE_Encrypt example in section 5.2 (HPKE-0-KE recipient, A128GCM
> content), the layer-0 unprotected header carries an IV (label 5) of
> 16 bytes:
>
> ```text
> 89115f10ecc1c7fd834442cb87929bc1
> ```
>
> RFC 9053 section 4.1 fixes the AES-GCM nonce for COSE at 96 bits
> (12 bytes). An implementation that enforces that rejects the example as
> published. AES-GCM itself accepts a 128-bit IV through GHASH, which is
> probably how the example was produced.
>
> The recipient layer is correct. With the example's private key, the
> HPKE-0-KE recipient (Recipient_structure `["HPKE Recipient", 1, h'a201182e0443626f62', h'']`)
> decapsulates to the content key, and that key decrypts the published
> ciphertext under the 16-byte IV. When we re-encrypt the same plaintext
> under a 12-byte IV and keep the recipient byte for byte, an
> implementation that enforces RFC 9053 decrypts it.
>
> Suggested fix: regenerate the section 5.2 example with a 12-byte IV. The
> recipient needs no change, since it does not depend on layer 0's IV.
>
> A smaller, editorial point: the plaintext of both examples is
> "This is the content." followed by a newline (0x0a), which the prose
> does not mention. Stating it would save implementers a byte-level
> comparison.
>
> We checked the other examples against our implementation: the section 5.1
> COSE_Encrypt0 example decrypts as published, and the COSE_Key examples in
> section 5.3 decode as published.

## Evidence

- `tests/unit/test_cose.py` holds the example as published (`DRAFT_ENCRYPT`,
  `DRAFT_KEY_5_2`) and shows each step: the published message is rejected
  with `FORMAT_INVALID`; the recipient yields a content key that opens the
  published ciphertext under the 16-byte IV; a copy re-encrypted under a
  12-byte IV, with the recipient unchanged, decrypts through the public API.
- RFC-0030, "Erratum found in the draft".
