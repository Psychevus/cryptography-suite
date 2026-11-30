# cryptography-suite-aws-kms

AWS KMS key provider for [cryptography-suite](https://github.com/Psychevus/cryptography-suite)
v4. Pre-release; not independently audited.

```python
import boto3
from botocore.config import Config

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite_aws_kms import PROVIDER_ID, AwsKmsProvider

kms = boto3.client(
    "kms",
    region_name="eu-west-1",
    config=Config(connect_timeout=3, read_timeout=5, retries={"max_attempts": 1}),
)
provider = AwsKmsProvider(kms)
protector = Protector(
    provider=provider,
    policy=Policy.enterprise(approved_providers=[PROVIDER_ID]),
    primary_key=KeyRef(PROVIDER_ID, "alias/payments"),
    audit_sink=audit_sink,
)
envelope = protector.seal(b"...", context=EncryptionContext({"tenant": "acme"}))
```

- You construct the boto3 client; the provider never reads credentials or the
  environment and does not import boto3 (install the `boto3` extra for it).
- Aliases resolve to the key ARN, which envelopes record as the immutable
  version. Each wrap uses `SYMMETRIC_DEFAULT` with the encryption context
  `{"cryptography-suite:binding": base64url(SHA-256(protected header))}`, so a
  wrapped key cannot be moved to another envelope, and CloudTrail links every
  key use to an envelope without revealing it.
- KMS errors map to the stable error codes; throttling and transient service
  errors are retryable within the policy's bounded retry budget.
- boto3 sets timeouts and retries per client, not per call, so the policy's
  `provider_timeout_ms` is checked between attempts but cannot cut a call
  short. Keep `connect_timeout` plus `read_timeout` within it (botocore
  defaults to 60 seconds each) and `max_attempts` at 1, so the SDK's retries
  do not stack with the policy's bounded retry budget.
- `cryptography_suite.providers.conformance.verify_provider` runs the RFC-0006
  conformance checks against a test key.
