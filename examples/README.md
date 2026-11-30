# Examples

Each example runs as is, with no cloud account or external service, and
`tests/contract/test_examples.py` runs every one of them, so they stay
correct. Where an example stands in an HPKE provider for a key service, the
production configuration is the same with `AwsKmsProvider`,
`GcpKmsProvider`, `AzureKeyVaultProvider`, or `VaultTransitProvider`.

| Example | Shows |
| --- | --- |
| [`quickstart.py`](quickstart.py) | Seal-only and open-capable sides, and context binding. |
| [`rotation_and_escrow.py`](rotation_and_escrow.py) | A primary and an offline escrow key, rotation by rewrap, and recovery when the key service is gone. |
| [`streaming_and_ranges.py`](streaming_and_ranges.py) | Atomic file output, authenticated range reads, and streamed restore. |
| [`quorum_ceremony.py`](quorum_ceremony.py) | Two-of-three recovery in which no custodian's private key moves. |
| [`hierarchical_tenants.py`](hierarchical_tenants.py) | One key-service call for 500 envelopes, and tenant isolation. |
| [`audit_trail.py`](audit_trail.py) | A signed, hash-chained audit trail, verification, and tamper detection. |
| [`cose_interop.py`](cose_interop.py) | COSE-HPKE messages and COSE_Key for devices and wallets. |

```console
python examples/quickstart.py
```

The [guides](../docs/guide/) explain each topic in depth, starting with the
[quick start](../docs/guide/quickstart.md).
