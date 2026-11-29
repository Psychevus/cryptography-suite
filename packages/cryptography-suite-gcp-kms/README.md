# cryptography-suite-gcp-kms

Google Cloud KMS key provider for
[cryptography-suite](https://github.com/Psychevus/cryptography-suite) v4.
Pre-release; not independently audited.

```python
from google.cloud import kms

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite_gcp_kms import PROVIDER_ID, GcpKmsProvider

key = "projects/acme/locations/europe-west4/keyRings/data/cryptoKeys/payments"
provider = GcpKmsProvider(kms.KeyManagementServiceClient(), health_key=key)
protector = Protector(
    provider=provider,
    policy=Policy.enterprise(approved_providers=[PROVIDER_ID]),
    primary_key=KeyRef(PROVIDER_ID, key),
    audit_sink=audit_sink,
)
envelope = protector.seal(b"...", context=EncryptionContext({"tenant": "acme"}))
```

- You construct the client; the provider never reads credentials or the
  environment and does not import the Google libraries (install the `google`
  extra for them).
- Envelopes record the exact CryptoKeyVersion that wrapped the data key.
  After rotating the CryptoKey, `Protector.rewrap` (or `rewrap_stream`) moves
  envelopes to the new primary version without touching their records.
- Every request and response is checked end to end with CRC32C.
- Post-quantum keys: CryptoKeys with purpose `KEY_ENCAPSULATION` and
  algorithm `ML_KEM_768`, `ML_KEM_1024`, or `KEM_XWING` (hybrid) wrap the
  data key as a standard RFC 9180 HPKE ciphertext; encapsulation runs
  locally on the cached public key and only `Decapsulate` reaches Cloud
  KMS, so the private key never leaves it. Unwrapping does not need
  ML-KEM on the client.
- Cloud KMS errors map to the stable error codes; quota and transient service
  errors are retryable within the policy's bounded retry budget. Each call
turns the client library's own retry off (it would otherwise retry for up
to 60 seconds per call) and gets only the time left before the
operation's deadline, so `provider_timeout_ms` holds.
- `cryptography_suite.providers.conformance.verify_provider` runs the RFC-0006
  conformance checks against a test key.
