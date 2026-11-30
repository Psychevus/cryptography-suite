"""A stateful model of a keyring's life: seal, rotate, disable, rewrap, open.

Hypothesis drives random sequences of operations against a KMS-style
primary (versioned, can be disabled) and an offline HPKE escrow key, and
checks the keyring invariants from RFC-0011 after every step:

* every envelope ever sealed still opens to its plaintext, through the
  escrow when its primary version has been disabled;
* every envelope names the escrow recipient, before and after rewrap;
* new envelopes and rewraps use the newest enabled primary version;
* range reads agree with the full plaintext.
"""

from __future__ import annotations

from conftest import property_examples
from fake_provider import FakeKeyProvider
from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
)

from cryptography_suite import EncryptionContext, KeyRef, Policy, Protector
from cryptography_suite.providers import ProviderKeyState
from cryptography_suite.providers.hpke import (
    HpkeRecipientProvider,
    generate_private_key,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="keyring-model")


class KeyringMachine(RuleBasedStateMachine):
    @initialize()
    def setup(self) -> None:
        self.kms = FakeKeyProvider("test.kms")
        self.kms.add_key("data", "1")
        self.latest = 1
        self.disabled: set[int] = set()
        self.escrow = HpkeRecipientProvider()
        escrow_key = self.escrow.add_identity("break-glass", generate_private_key())
        self.escrow_key = escrow_key
        self.protector = Protector(
            providers=[self.kms, self.escrow],
            policy=Policy(chunk_size=8, max_chunk_size=1024),
            primary_key=KeyRef("test.kms", "data"),
            additional_keys=[KeyRef(escrow_key.provider_id, "break-glass")],
        )
        self.envelopes: list[tuple[bytes, bytes]] = []

    def _primary_version(self, envelope: bytes) -> int:
        recipients = self.protector.inspect(envelope).recipients
        assert recipients[0].provider_id == "test.kms"
        assert recipients[0].version is not None
        return int(recipients[0].version)

    @rule(plaintext=st.binary(max_size=40))
    def seal(self, plaintext: bytes) -> None:
        envelope = self.protector.seal(plaintext, context=CONTEXT).data
        assert self._primary_version(envelope) == self.latest
        self.envelopes.append((envelope, plaintext))

    @rule()
    def rotate(self) -> None:
        self.latest += 1
        self.kms.add_key("data", str(self.latest))

    @precondition(lambda self: self.latest > 1)
    @rule(data=st.data())
    def disable_an_old_version(self, data: st.DataObject) -> None:
        version = data.draw(st.integers(1, self.latest - 1))
        self.kms.set_state("data", str(version), ProviderKeyState.DISABLED)
        self.disabled.add(version)

    @precondition(lambda self: bool(self.envelopes))
    @rule(data=st.data())
    def rewrap(self, data: st.DataObject) -> None:
        index = data.draw(st.integers(0, len(self.envelopes) - 1))
        envelope, plaintext = self.envelopes[index]
        moved = self.protector.rewrap(
            envelope, destination_key=KeyRef("test.kms", "data")
        ).data
        assert self._primary_version(moved) == self.latest
        self.envelopes[index] = (moved, plaintext)

    @precondition(lambda self: bool(self.envelopes))
    @rule(data=st.data())
    def read_a_range(self, data: st.DataObject) -> None:
        envelope, plaintext = data.draw(st.sampled_from(self.envelopes))
        offset = data.draw(st.integers(0, len(plaintext) + 2))
        length = data.draw(st.integers(0, len(plaintext) + 2))
        assert (
            self.protector.open_range(
                envelope, offset=offset, length=length, context=CONTEXT
            )
            == plaintext[offset : offset + length]
        )

    @invariant()
    def everything_still_opens_and_keeps_its_escrow(self) -> None:
        for envelope, plaintext in self.envelopes:
            assert self.protector.open(envelope, context=CONTEXT) == plaintext
            recipients = self.protector.inspect(envelope).recipients
            assert recipients[-1] == self.escrow_key

    @invariant()
    def the_escrow_alone_opens_everything(self) -> None:
        """Losing the whole KMS (a region outage) loses no data."""
        offline = Protector(
            provider=self.escrow,
            policy=Policy(chunk_size=8, max_chunk_size=1024),
            primary_key=self.escrow_key,
        )
        for envelope, plaintext in self.envelopes:
            assert offline.open(envelope, context=CONTEXT) == plaintext


KeyringMachine.TestCase.settings = settings(
    max_examples=property_examples(40),
    stateful_step_count=25,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
test_keyring_model = KeyringMachine.TestCase
