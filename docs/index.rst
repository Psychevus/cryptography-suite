Cryptography Suite
==================

Policy-driven envelope encryption for Python. A small API seals application
data under a fresh data key, wraps that key with an explicitly chosen key
provider, binds the result to the application context, and opens it again
only when every byte and every binding verifies.

.. warning::

   ``4.0.0.dev0`` is a pre-release. The core is implemented and tested, but it
   is not independently audited and the envelope format is not yet frozen.
   Do not use it to protect production data yet. Version 3.0.0 on PyPI is the
   retired v3 educational toolkit and is unrelated to this API.

.. toctree::
   :maxdepth: 1
   :caption: Specification

   v4/spec/envelope-format

.. toctree::
   :maxdepth: 1
   :caption: Security and performance

   v4/security/threat-model
   v4/security/audit-scope
   v4/benchmarks

.. toctree::
   :maxdepth: 1
   :caption: API reference

   api/modules
   api/public_api_table

.. toctree::
   :maxdepth: 1
   :caption: Design RFCs
   :glob:

   v4/rfcs/*

.. toctree::
   :maxdepth: 1
   :caption: Architecture
   :glob:

   v4/architecture/*

.. toctree::
   :maxdepth: 1
   :caption: Phase evidence
   :glob:

   v4/phase-2-summary
   v4/phase-3/*
   v4/phase-4a/*
   v4/baseline/*
