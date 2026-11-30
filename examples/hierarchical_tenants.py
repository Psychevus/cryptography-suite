"""One branch key per tenant: one key-service call serves many envelopes,
and one tenant's reader never opens another tenant's envelopes.

    python examples/hierarchical_tenants.py
"""

from __future__ import annotations

from cryptography_suite import EncryptionContext, Policy, Protector, ProviderError
from cryptography_suite.providers.hierarchical import (
    HierarchicalKeyProvider,
    InMemoryBranchKeyStore,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)


def main() -> None:
    # The root key normally lives in a cloud key service.
    root = HpkeRecipientProvider(provider_id="example.kms")
    root_key = root.add_identity("root", generate_private_key())
    branches = HierarchicalKeyProvider(
        store=InMemoryBranchKeyStore(),  # or your database-backed store
        root=root,
        root_key=root_key,
        cache_ttl=300,
    )
    acme = branches.create_branch_key("tenant-acme")
    globex = branches.create_branch_key("tenant-globex")

    def tenant(key: object) -> Protector:
        return Protector(providers=[branches], policy=Policy(), primary_key=key)  # type: ignore[arg-type]

    acme_protector, globex_protector = tenant(acme), tenant(globex)
    acme_context = EncryptionContext({"tenant": "acme"}, purpose="orders")
    envelopes = [
        acme_protector.seal(f"order {n}".encode(), context=acme_context)
        for n in range(500)
    ]
    for n, envelope in enumerate(envelopes):
        assert (
            acme_protector.open(envelope, context=acme_context) == f"order {n}".encode()
        )
    print(f"500 seals and 500 opens, {branches.root_calls} key-service unwrap(s)")

    # Globex's reader does not trust acme's branch key, so it never asks
    # for it, even though both live in the same provider.
    try:
        globex_protector.open(envelopes[0], context=acme_context)
    except ProviderError as error:
        print(f"cross-tenant open refused: {error.code.value}")
    else:
        raise AssertionError("another tenant's envelope must not open")
    print("hierarchical tenants: ok")


if __name__ == "__main__":
    main()
