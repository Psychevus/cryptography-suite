API reference
=============

The package root exports exactly the names an application needs to seal and
open envelopes. Providers, streaming, audit, and COSE live in their own
modules and are imported explicitly.

Package root
------------

.. automodule:: cryptography_suite

The root exports ``Protector``, ``Policy``, ``EncryptionContext``,
``KeyRef``, ``KeyProvider``, ``Envelope``, ``EnvelopeMetadata``,
``ErrorCode``, and the error classes. Each is documented below, in the
module that defines it.

Protector
---------

.. automodule:: cryptography_suite.protector
   :members:

Policy
------

.. automodule:: cryptography_suite.policy
   :members:

Encryption context
------------------

.. automodule:: cryptography_suite.context
   :members: EncryptionContext

Errors
------

.. automodule:: cryptography_suite.errors
   :members:
   :show-inheritance:

Envelope models
---------------

.. automodule:: cryptography_suite.envelope
   :members:

Provider contract
-----------------

.. automodule:: cryptography_suite.providers
   :members:

HPKE recipients
---------------

.. automodule:: cryptography_suite.providers.hpke
   :members:

Quorum recipients
-----------------

.. automodule:: cryptography_suite.providers.quorum
   :members:

Hierarchical keys
-----------------

.. automodule:: cryptography_suite.providers.hierarchical
   :members:

Provider conformance
--------------------

.. automodule:: cryptography_suite.providers.conformance
   :members:

Streaming
---------

.. automodule:: cryptography_suite.streaming
   :members:

Audit events
------------

.. automodule:: cryptography_suite.audit
   :members:

Audit chain
-----------

.. automodule:: cryptography_suite.audit.chain
   :members:

Audit fan-out
-------------

.. automodule:: cryptography_suite.audit.fanout
   :members:

COSE-HPKE
---------

.. automodule:: cryptography_suite.cose
   :members:

Migration
---------

.. automodule:: cryptography_suite.migration
   :members:

Lifecycle
---------

.. automodule:: cryptography_suite.lifecycle
   :members:

Legacy readers
--------------

.. automodule:: cryptography_suite.legacy
   :members:
