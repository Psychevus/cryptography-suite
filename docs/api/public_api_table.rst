Public API Inventory
====================

.. list-table:: Public API Inventory
   :header-rows: 1

   * - API
     - Summary
     - Status
   * - ``AuthenticationError``
     - Protected data authentication failure.
     - Root
   * - ``ContextMismatchError``
     - Caller context did not match without identifying the mismatched value.
     - Root
   * - ``CryptographySuiteError``
     - Base class for stable errors with immutable, redacted fields.
     - Root
   * - ``EncryptionContext``
     - A bounded, immutable context mapping.
     - Root
   * - ``Envelope``
     - An immutable byte container that makes no authentication claim.
     - Root
   * - ``EnvelopeError``
     - Envelope structure, format, or resource-limit failure.
     - Root
   * - ``EnvelopeMetadata``
     - A redacted structural view; authentication is explicit.
     - Root
   * - ``ErrorCode``
     - Stable machine-readable v4 error codes.
     - Root
   * - ``KeyProvider``
     - Base class for protocol classes.
     - Root
   * - ``KeyRef``
     - KeyRef(provider_id: 'str', key_id: 'str', version: 'str | None' = None)
     - Root
   * - ``MigrationError``
     - Explicit migration transaction failure.
     - Root
   * - ``Policy``
     - Frozen authority for envelope, provider, and resource decisions.
     - Root
   * - ``PolicyError``
     - Policy validation or authorization failure.
     - Root
   * - ``Protector``
     - Seal and open envelopes with an explicit provider and policy.
     - Root
   * - ``ProviderError``
     - Normalized provider failure.
     - Root
   * - ``AuditEvent``
     - AuditEvent(schema_version: 'str', event_id: 'str', occurred_at: 'datetime', operation_id: 'str', event_type: 'str', outcome: 'str', policy_id: 'str', error_code: 'ErrorCode | None' = None, component_id: 'str | None' = None, provider_id: 'str | None' = None, key_identifier_hash: 'str | None' = None, envelope_identifier_hash: 'str | None' = None, retry_attempt: 'int | None' = None, transition: 'str | None' = None, latency_bucket: 'str | None' = None, integrity_checkpoint_ref: 'str | None' = None)
     - Audit
   * - ``AuditSink``
     - Base class for protocol classes.
     - Audit
   * - ``AuthenticationStatus``
     - str(object='') -> str
     - Envelope
   * - ``Envelope``
     - An immutable byte container that makes no authentication claim.
     - Envelope
   * - ``EnvelopeMetadata``
     - A redacted structural view; authentication is explicit.
     - Envelope
   * - ``LegacyAdapter``
     - Base class for protocol classes.
     - Legacy declarations
   * - ``LegacyFormat``
     - str(object='') -> str
     - Legacy declarations
   * - ``KeyRecord``
     - KeyRecord(logical_key_id: 'str', key: 'KeyRef', state: 'KeyState', generation: 'int')
     - Lifecycle
   * - ``KeyState``
     - str(object='') -> str
     - Lifecycle
   * - ``KeyCapability``
     - str(object='') -> str
     - Providers
   * - ``KeyDescription``
     - KeyDescription(key: 'KeyRef', capabilities: 'frozenset[KeyCapability]', state: 'ProviderKeyState', observed_at: 'datetime')
     - Providers
   * - ``KeyProvider``
     - Base class for protocol classes.
     - Providers
   * - ``KeyRef``
     - KeyRef(provider_id: 'str', key_id: 'str', version: 'str | None' = None)
     - Providers
   * - ``ProviderHealth``
     - ProviderHealth(provider_id: 'str', status: 'ProviderHealthStatus', observed_at: 'datetime')
     - Providers
   * - ``ProviderHealthStatus``
     - str(object='') -> str
     - Providers
   * - ``ProviderKeyState``
     - str(object='') -> str
     - Providers
   * - ``ProviderRequest``
     - ProviderRequest(deadline: 'datetime | None', cancel: 'Callable[[], bool] | None', operation_id: 'str', idempotency_key: 'str | None' = None)
     - Providers
   * - ``ReadOnlySecret``
     - Borrowed secret access valid only for the owning buffer's lifetime.
     - Providers
   * - ``SecretBuffer``
     - Closable secret storage without serialization or raw export methods.
     - Providers
   * - ``WrappedKey``
     - WrappedKey(provider_id: 'str', key_id: 'str', version: 'str', wrapping_algorithm: 'str', opaque_bytes: 'bytes', metadata: 'Mapping[str, str]')
     - Providers
   * - ``SinkState``
     - str(object='') -> str
     - Streaming
   * - ``TransactionalSink``
     - Base class for protocol classes.
     - Streaming
