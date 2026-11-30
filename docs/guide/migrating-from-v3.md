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

There is no compatibility layer: v4 does not import v3 code, read v3
formats, or keep v3 names.

## Moving data

Until legacy adapters ship, move data by decrypting it with v3 in an isolated
environment and sealing the plaintext with v4:

1. Install v3 and v4 in separate virtual environments; they share a
   distribution name and cannot be installed together.
2. Decrypt each v3 file with the v3 code that wrote it, into a protected
   temporary location.
3. Seal the plaintext with `cryptosuite encrypt` or `Protector.seal_stream`,
   with a context that records what the data is.
4. Verify the new envelope opens, then destroy the plaintext and, when you
   no longer need them, the v3 files and keys.

[RFC-0008](../v4/rfcs/RFC-0008-legacy-and-migration-policy.md) defines
explicit, transactional migration adapters for the v3 file formats
(`cryptosuite migrate`, `Policy.migration`). They are planned; this release
ships none, and `cryptosuite migrate` refuses every input.
