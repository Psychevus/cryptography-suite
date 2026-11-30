"""Fuzzing every boundary that reads untrusted input.

Each public parser is fed arbitrary and structure-aware malformed input and
must either succeed or raise one of its documented exception types: never an
``IndexError``, ``KeyError``, ``struct.error``, ``UnicodeDecodeError``,
``RecursionError``, or another accident of the implementation. The CLI must
always return a documented exit code and never raise.
"""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path

import pytest
from conftest import property_examples
from cryptography.hazmat.primitives.asymmetric import ed25519
from fake_provider import FakeKeyProvider
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cryptography_suite import (
    CryptographySuiteError,
    EncryptionContext,
    Policy,
    Protector,
)
from cryptography_suite.audit.chain import (
    AuditChain,
    AuditChainError,
    verify_audit_chain,
)
from cryptography_suite.cli.main import main
from cryptography_suite.protector import inspect_envelope
from cryptography_suite.providers.hpke import (
    HpkeKem,
    load_private_key_pem,
    load_public_key_text,
)

CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="fuzz")
PROVIDER = FakeKeyProvider()
PROTECTOR = Protector(
    provider=PROVIDER,
    policy=Policy(chunk_size=8, max_chunk_size=1024),
    primary_key=PROVIDER.add_key("fuzz"),
)
VALID = PROTECTOR.seal(b"seed plaintext for structure", context=CONTEXT).data
FUZZ = settings(
    max_examples=property_examples(200),
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)


def _mutated(data: bytes) -> st.SearchStrategy[bytes]:
    """Structure-aware inputs: splice random bytes into a valid envelope."""

    @st.composite
    def build(draw: st.DrawFn) -> bytes:
        start = draw(st.integers(0, len(data)))
        end = draw(st.integers(start, min(len(data), start + 16)))
        return data[:start] + draw(st.binary(max_size=16)) + data[end:]

    return build()


@FUZZ
@given(data=st.one_of(st.binary(max_size=512), _mutated(VALID)))
def test_envelope_readers_raise_only_typed_errors(data: bytes) -> None:
    for read in (
        lambda: inspect_envelope(data),
        lambda: inspect_envelope(io.BytesIO(data)),
        lambda: PROTECTOR.open(data, context=CONTEXT),
        lambda: PROTECTOR.open_range(data, offset=2, length=9, context=CONTEXT),
    ):
        try:
            read()
        except CryptographySuiteError:
            pass


TEXT_PREFIXES = [f"cs4hpke1-{kem.value}:" for kem in HpkeKem] + ["", "cs4hpke1-"]


@FUZZ
@given(
    prefix=st.sampled_from(TEXT_PREFIXES),
    payload=st.one_of(
        st.text(max_size=80),
        st.binary(max_size=1700).map(
            lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        ),
    ),
)
def test_public_key_text_raises_only_documented_errors(
    prefix: str, payload: str
) -> None:
    try:
        load_public_key_text(prefix + payload)
    except (ValueError, CryptographySuiteError):
        pass


PEM_LABELS = ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY", "X"]


@FUZZ
@given(
    blocks=st.lists(
        st.tuples(st.sampled_from(PEM_LABELS), st.binary(max_size=200)),
        max_size=3,
    ),
    junk=st.binary(max_size=40),
    password=st.one_of(st.none(), st.binary(min_size=1, max_size=12)),
)
def test_private_key_pem_raises_only_value_error(
    blocks: list[tuple[str, bytes]], junk: bytes, password: bytes | None
) -> None:
    pem = junk + b"".join(
        b"-----BEGIN %s-----\n%s\n-----END %s-----\n"
        % (label.encode(), base64.b64encode(body), label.encode())
        for label, body in blocks
    )
    with pytest.raises(ValueError):
        load_private_key_pem(pem, password=password)


JSON_VALUES = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=12),
    lambda inner: (
        st.lists(inner, max_size=4)
        | st.dictionaries(st.text(max_size=24), inner, max_size=6)
    ),
    max_leaves=20,
)


@FUZZ
@given(
    document=st.one_of(
        st.binary(max_size=200),
        st.dictionaries(
            st.sampled_from(
                [
                    "schema_version",
                    "profile",
                    "chunk_size",
                    "max_chunk_size",
                    "allowed_provider_ids",
                    "required_context_keys",
                    "audit_required",
                    "unknown",
                ]
            ),
            JSON_VALUES,
            max_size=6,
        ).map(lambda value: json.dumps(value).encode()),
    )
)
def test_policy_documents_raise_only_value_or_type_errors(document: bytes) -> None:
    try:
        Policy.from_json(document)
    except (ValueError, TypeError):
        pass


@FUZZ
@given(
    values=st.dictionaries(
        st.one_of(st.text(max_size=300), st.integers(), st.none()),
        st.one_of(st.text(max_size=40), st.binary(max_size=40), st.integers()),
        max_size=6,
    ),
    purpose=st.one_of(st.none(), st.text(max_size=40), st.integers()),
)
def test_context_construction_raises_only_value_or_type_errors(
    values: dict[object, object], purpose: object
) -> None:
    try:
        EncryptionContext(values, purpose=purpose)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        pass


SIGNING_KEY = ed25519.Ed25519PrivateKey.generate()


def _valid_chain_lines() -> list[str]:
    lines: list[str] = []

    class Writer:
        def write_record(self, line: str) -> None:
            lines.append(line)

    chain = AuditChain(Writer(), SIGNING_KEY, chain_id="test.fuzz")
    protector = Protector(
        provider=PROVIDER,
        policy=Policy(chunk_size=8, max_chunk_size=1024),
        primary_key=PROVIDER.add_key("audit"),
        audit_sink=chain,
    )
    protector.open(protector.seal(b"x", context=CONTEXT), context=CONTEXT)
    return lines


CHAIN = _valid_chain_lines()


@FUZZ
@given(
    data=st.data(),
    garbage=st.lists(st.one_of(st.text(max_size=120), JSON_VALUES.map(json.dumps))),
)
def test_audit_chain_verification_reports_instead_of_crashing(
    data: st.DataObject, garbage: list[str]
) -> None:
    lines = list(CHAIN)
    for item in garbage:
        lines.insert(data.draw(st.integers(0, len(lines))), item)
    mutate_a_record = data.draw(st.booleans())
    if lines and mutate_a_record:
        index = data.draw(st.integers(0, len(lines) - 1))
        record = lines[index]
        cut = data.draw(st.integers(0, len(record)))
        lines[index] = record[:cut] + data.draw(st.text(max_size=8)) + record[cut:]
    try:
        verify_audit_chain(lines, SIGNING_KEY.public_key(), chain_id="test.fuzz")
    except AuditChainError as error:
        assert error.line >= 1


VOCABULARY = [
    "encrypt",
    "decrypt",
    "inspect",
    "rewrap",
    "migrate",
    "provider",
    "health",
    "policy",
    "validate",
    "doctor",
    "--output",
    "json",
    "text",
    "--input",
    "--provider-config",
    "--policy",
    "--context-file",
    "--secret-fd",
    "--timeout",
    "--overwrite",
    "-",
    "3",
    "0",
    "missing.json",
    "garbage.json",
]


@settings(
    max_examples=property_examples(120),
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(argv=st.lists(st.sampled_from(VOCABULARY) | st.text(max_size=12), max_size=9))
def test_cli_always_returns_a_documented_exit_code(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "garbage.json").write_text('{"schema_version": 7}', encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = main(
        argv,
        stdin=io.BytesIO(b"not an envelope"),
        stdout=out,
        stderr=err,
        interactive=False,
    )
    assert code in {0, 2, 3, 4, 5, 6, 7, 8, 9, 10}, (argv, code, err.getvalue())
