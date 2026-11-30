# Migrating from version 3

Version 4 is a new product with the same name. Version 3 (`cryptography-suite`
3.0.0 on PyPI) was an educational toolkit of primitives, demos, and
pipelines; it is retired, receives no security fixes, and has known
weaknesses recorded in the
[Phase 1 security findings](../v4/baseline/security-findings.md). Do not use
it to protect real data.

## What changed

| Version 3 | Version 4 |
| --- | --- |
| Many primitives and algorithm choices exposed to callers | One API, `Protector`, with no algorithm, key-size, nonce, or KDF choices |
| Keys handled by the application | Keys held by providers, usually a key service; data keys never leave the SDK |
| Several ad hoc file formats | One specified envelope format with test vectors and a conformance suite |
| The `cryptography-suite` command | The `cryptosuite` command, with stable exit codes and JSON status |
| Demos, pipelines, visualization, code generation | Removed |

There is no compatibility layer: v4 does not import v3 code or keep v3
names. It does read v3's encrypted files, but only to move them into v4
envelopes.

## Which format your files are in

| You used | Format | Notes |
| --- | --- | --- |
| `encrypt_file` of 3.0.0 | `raw-aes` | Salt, nonce, and AES-GCM output, with no header. |
| `aes_encrypt` of 3.0.0 | `password-aes-v3` | The same bytes as Base64 text. |
| `encrypt_file` of the unreleased 3.x line | `csf-v2` | Starts with `CSF!`. |
| An older CSF file | `csf-v1` | Its header is not authenticated. |

`raw-aes` and `password-aes-v3` do not record which key derivation they
used: you declare it. 3.0.0 used Argon2id when pyca/cryptography provided
it, and scrypt otherwise, unless you passed `kdf=` yourself. If you changed
the `CRYPTOSUITE_ARGON2_*` environment variables, declare the same values in
`LegacyKdf`.

## Migrate a file

Migration needs a policy that names the formats and a deadline. Nothing is
detected: you name the format, and the permission ends on the date you set.

```python
import io
from datetime import UTC, datetime, timedelta

from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.legacy import LegacyKdf
from cryptography_suite.migration import migrate_legacy
from cryptography_suite.providers.hpke import HpkeRecipientProvider, generate_private_key

policy = Policy.migration(
    deadline=datetime.now(UTC) + timedelta(days=90),
    legacy_formats=["raw-aes"],
)
provider = HpkeRecipientProvider()
key = provider.add_identity("archive", generate_private_key())
protector = Protector(provider=provider, policy=policy, primary_key=key)
context = EncryptionContext({"tenant": "acme"}, purpose="archive")
```

To show the call, this builds a file as 3.0.0's `encrypt_file` with scrypt
wrote it:

```python
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

salt, nonce = os.urandom(16), os.urandom(12)
v3_key = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(b"v3 password")
legacy_file = salt + nonce + AESGCM(v3_key).encrypt(nonce, b"board minutes", None)
```

A dry run does everything, including the key-service calls and the
verification, and publishes nothing:

```python
receipt = migrate_legacy(
    protector,
    io.BytesIO(legacy_file),
    None,  # dry run
    legacy_format="raw-aes",
    password=b"v3 password",
    context=context,
    kdf=LegacyKdf("scrypt"),
)
print(receipt.verification, receipt.plaintext_bytes)  # verified 13
```

Then publish, with a sink such as `file_sink`, once you have a backup of the
source:

```python
from pathlib import Path

from cryptography_suite.streaming import file_sink

root = Path("migrated").resolve()
root.mkdir()
receipt = migrate_legacy(
    protector,
    io.BytesIO(legacy_file),
    file_sink(output_root=root, relative_destination="minutes.cse", policy=policy),
    legacy_format="raw-aes",
    password=b"v3 password",
    context=context,
    kdf=LegacyKdf("scrypt"),
    backup_confirmed=True,
)
assert protector.open((root / "minutes.cse").read_bytes(), context=context) == b"board minutes"
Path("minutes.receipt.json").write_text(receipt.to_json())
```

What happens, and what is guaranteed:

- The legacy file is decrypted as a stream straight into a new v4 envelope;
  no plaintext is written anywhere.
- The legacy authentication tag is checked at the end of the file, and a
  second reader reopens the new envelope through the public API. Only if
  both succeed, and the plaintext matches, is the envelope published.
- A wrong password, a damaged file, a failed verification, or a cancellation
  publishes nothing.
- The source is never modified or deleted. Delete it through your own
  retention process once you have checked the receipt.

The receipt (`cs-migration-receipt/1`) records digests and sizes of the
source and the envelope, the recipients, the policy, the key derivation, and
any warnings, such as an unauthenticated `csf-v1` header. It contains no
password, plaintext, context value, or path. Keep it with the envelope.

## With the command line

```console
$ cryptosuite --provider-config keys.json --policy migration-policy.json \
      migrate --legacy-format raw-aes --legacy-kdf scrypt \
      --input minutes.enc --output minutes.cse --receipt minutes.receipt.json \
      --context-file context.json --secret-fd 3 3< identity.pem
Legacy password:
```

That is a dry run; add `--execute --backup-confirmed` to publish. The
password is asked for on the terminal, or read from `--password-fd`; it is
never taken from an argument or the environment. The private key is needed
because the new envelope is opened again to verify it. The policy file is
`Policy.migration(...).to_json()`.

## What is not migrated

v3 key stores (`local-keystore`) and loose key files (`pem-der`) are key
material, not encrypted content; their migration is not implemented. Import
such keys into your key service with its own tools, or keep them only as
long as you need them to decrypt v3 data.
