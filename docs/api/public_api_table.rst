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
     - The application context an envelope is bound to, such as a tenant.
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
     - A key service that wraps and unwraps data keys (RFC-0006).
     - Root
   * - ``KeyRef``
     - A reference to a key of one provider, optionally to one version.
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
     - Seal and open envelopes with explicit providers and a policy.
     - Root
   * - ``ProviderError``
     - Normalized provider failure.
     - Root
   * - ``AuditEvent``
     - One ``cs-audit/1`` event: what happened, never what was protected.
     - Audit
   * - ``AuditSink``
     - Receives :class:`AuditEvent` records as ``Protector`` operations run.
     - Audit
   * - ``AuthenticationStatus``
     - How much of an envelope a result vouches for.
     - Envelope
   * - ``Envelope``
     - An immutable byte container that makes no authentication claim.
     - Envelope
   * - ``EnvelopeMetadata``
     - A redacted structural view; authentication is explicit.
     - Envelope
   * - ``LegacyAdapter``
     - A migration adapter for one legacy format (RFC-0008).
     - Legacy declarations
   * - ``LegacyFormat``
     - Legacy formats RFC-0008 plans migration adapters for; none ships yet.
     - Legacy declarations
   * - ``KeyRecord``
     - A key version's lifecycle state within a logical key.
     - Lifecycle
   * - ``KeyState``
     - Lifecycle states of a key version (RFC-0006).
     - Lifecycle
   * - ``KeyCapability``
     - What a key version can do for this caller.
     - Providers
   * - ``KeyDescription``
     - A key resolved to an immutable version, with its state and capabilities.
     - Providers
   * - ``KeyProvider``
     - A key service that wraps and unwraps data keys (RFC-0006).
     - Providers
   * - ``KeyRef``
     - A reference to a key of one provider, optionally to one version.
     - Providers
   * - ``ProviderHealth``
     - A provider's health, as observed at ``observed_at``.
     - Providers
   * - ``ProviderHealthStatus``
     - The result of a provider health check.
     - Providers
   * - ``ProviderKeyState``
     - The lifecycle state of a key version at its provider.
     - Providers
   * - ``ProviderRequest``
     - Per-call controls a ``Protector`` passes to its providers.
     - Providers
   * - ``ReadOnlySecret``
     - Borrowed secret access valid only for the owning buffer's lifetime.
     - Providers
   * - ``SecretBuffer``
     - Closable secret storage without serialization or raw export methods.
     - Providers
   * - ``SecretBytes``
     - A closable secret buffer satisfying the ``SecretBuffer`` protocol.
     - Providers
   * - ``WrappedKey``
     - A data key wrapped by one provider, as recorded in an envelope.
     - Providers
   * - ``SinkState``
     - The state of a transactional sink.
     - Streaming
   * - ``TransactionalSink``
     - Output that becomes visible only when it is committed.
     - Streaming
   * - ``file_sink``
     - Return a sink that publishes ``relative_destination`` on commit.
     - Streaming
   * - ``filesystem_capabilities``
     - Report the atomic-output guarantees this platform gives under a root.
     - Streaming
