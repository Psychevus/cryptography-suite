# cryptography-suite-azure-keyvault

Azure Key Vault and Managed HSM key provider for
[cryptography-suite](https://github.com/Psychevus/cryptography-suite) v4.
Pre-release; not independently audited.

```python
from azure.core.pipeline.policies import RetryPolicy
from azure.identity import DefaultAzureCredential
from azure.keyvault.keys import KeyClient

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite_azure_keyvault import PROVIDER_ID, AzureKeyVaultProvider

client = KeyClient(
    vault_url="https://acme-payments.vault.azure.net",
    credential=DefaultAzureCredential(),
    retry_policy=RetryPolicy(retry_total=0),
)
protector = Protector(
    provider=AzureKeyVaultProvider(client),
    policy=Policy.enterprise(approved_providers=[PROVIDER_ID]),
    primary_key=KeyRef(PROVIDER_ID, "payments"),
    audit_sink=audit_sink,
)
envelope = protector.seal(b"...", context=EncryptionContext({"tenant": "acme"}))
```

- You construct the client; the provider never reads credentials or the
  environment and does not import the Azure libraries (install the `azure`
  extra for them).
- RSA keys (`RSA` or `RSA-HSM`, 2048 bits or more) with the `wrapKey` and
  `unwrapKey` operations are supported. Wrapping uses RSA-OAEP-256.
- Envelopes record the exact key version. After rotating the key,
  `Protector.rewrap` (or `rewrap_stream`) moves envelopes to the new version
  without touching their records; old versions keep unwrapping what they
  wrapped.
- RSA-OAEP takes no associated data, so each wrap encrypts the data key
  together with a digest of the envelope header and unwrap verifies it; a
  wrapped key cannot be moved to another envelope.
- Disabled, expired, and not-yet-valid key versions are reported as disabled,
  so the protector falls back to another recipient such as an escrow key.
- Key Vault errors map to the stable error codes; throttling and transient
  service errors are retryable within the policy's bounded retry budget.
- `cryptography_suite.providers.conformance.verify_provider` runs the RFC-0006
  conformance checks against a test key.
