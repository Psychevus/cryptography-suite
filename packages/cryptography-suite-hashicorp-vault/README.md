# cryptography-suite-hashicorp-vault

HashiCorp Vault Transit key provider for
[cryptography-suite](https://github.com/Psychevus/cryptography-suite) v4.
Pre-release; not independently audited.

```python
import hvac

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite_hashicorp_vault import PROVIDER_ID, VaultTransitProvider

client = hvac.Client(url="https://vault.internal:8200", token=vault_token, timeout=5)
protector = Protector(
    provider=VaultTransitProvider(client, mount_point="transit"),
    policy=Policy.enterprise(approved_providers=[PROVIDER_ID]),
    primary_key=KeyRef(PROVIDER_ID, "payments"),
    audit_sink=audit_sink,
)
envelope = protector.seal(b"...", context=EncryptionContext({"tenant": "acme"}))
```

- You construct the client (address, authentication method, TLS,
  namespace); the provider never reads tokens or the environment and does
  not import hvac (install the `hvac` extra for it).
- Transit keys of type `aes256-gcm96`, `aes128-gcm96`, or
  `chacha20-poly1305` (not derived, not convergent) are supported. Each wrap
  sends the envelope header's digest as Transit `associated_data`, so Vault
  itself authenticates the binding; this needs a Vault release whose Transit
  API accepts `associated_data`.
- Envelopes record the exact key version. After `vault write -f
  transit/keys/<name>/rotate`, `Protector.rewrap` moves envelopes to the new
  latest version; raising `min_decryption_version` reports older versions as
  disabled, so the protector falls back to an escrow recipient.
- Vault errors map to the stable error codes; rate limits, sealed or standby
  nodes, and transport failures are retryable within the policy's budget.
- hvac sets its timeout per client, not per call, so the policy's
  `provider_timeout_ms` is checked between attempts but cannot cut a call
  short. Keep the client's `timeout` (30 seconds by default) within it.
- `cryptography_suite.providers.conformance.verify_provider` runs the RFC-0006
  conformance checks against a test key.
