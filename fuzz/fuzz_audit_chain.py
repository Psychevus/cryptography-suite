"""Coverage-guided fuzzing of audit-chain verification (RFC-0036 gate 4).

``verify_audit_chain`` reports a broken chain as ``AuditChainError`` with
the line it stopped at, and raises nothing else.
"""

from __future__ import annotations

import sys

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.audit.chain import (
    AuditChain,
    AuditChainError,
    verify_audit_chain,
)
from cryptography_suite.providers.hpke import HpkeRecipientProvider

# Fixed keys, so that the seed chain made at build time verifies here. They
# protect nothing.
SIGNING_KEY = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(64, 96)))
CHAIN_ID = "fuzz.chain"


def seeds() -> list[bytes]:
    lines: list[str] = []

    class Writer:
        def write_record(self, line: str) -> None:
            lines.append(line)

    provider = HpkeRecipientProvider()
    key = provider.add_identity(
        "fuzz", x25519.X25519PrivateKey.from_private_bytes(bytes(range(32)))
    )
    protector = Protector(
        provider=provider,
        policy=Policy(),
        primary_key=key,
        audit_sink=AuditChain(Writer(), SIGNING_KEY, chain_id=CHAIN_ID),
    )
    context = EncryptionContext({"tenant": "fuzz"}, purpose="fuzz")
    protector.open(protector.seal(b"x", context=context), context=context)
    return ["\n".join(lines).encode(), lines[0].encode()]


def test_one_input(data: bytes) -> None:
    public_key = SIGNING_KEY.public_key()
    for lines in (data.decode("utf-8", "replace").split("\n"), data.split(b"\n")):
        try:
            verify_audit_chain(lines, public_key, chain_id=CHAIN_ID)
        except AuditChainError as error:
            if error.line < 1:
                raise AssertionError("a chain error names no line") from error


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
