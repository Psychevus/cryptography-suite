"""A signed, hash-chained audit trail of every operation, and its check.

python examples/audit_trail.py
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

from cryptography_suite import EncryptionContext, Policy, Protector
from cryptography_suite.audit.chain import (
    AuditChain,
    AuditChainError,
    verify_audit_chain,
)
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="audited")


class AppendOnlyFile:
    """Each record is one line, flushed to disk before the call returns."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def write_record(self, line: str) -> None:
        with open(self._path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())


def main() -> None:
    signing_key = ed25519.Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "audit.jsonl"
        chain = AuditChain(
            AppendOnlyFile(log), signing_key, chain_id="example.payments"
        )

        provider = HpkeRecipientProvider()
        key = provider.add_identity("payments", generate_private_key())
        protector = Protector(
            provider=provider, policy=Policy(), primary_key=key, audit_sink=chain
        )
        envelope = protector.seal(b"payroll", context=CONTEXT)
        protector.open(envelope, context=CONTEXT)

        # Publish the checkpoint where the writer cannot change it.
        checkpoint = chain.checkpoint()
        lines = log.read_text(encoding="utf-8").splitlines()
        end = verify_audit_chain(
            lines,
            signing_key.public_key(),
            chain_id="example.payments",
            expected_end=checkpoint,
        )
        assert end == checkpoint and len(lines) == 4  # started/succeeded, twice

        # Deleting a record is detected, with its line number.
        try:
            verify_audit_chain(
                lines[:1] + lines[2:],
                signing_key.public_key(),
                chain_id="example.payments",
                expected_end=checkpoint,
            )
        except AuditChainError as error:
            print(f"tampering detected: {error.reason.value} at line {error.line}")
        else:
            raise AssertionError("a deleted record must be detected")
    print("audit trail: ok")


if __name__ == "__main__":
    main()
