"""Coverage-guided fuzzing of the JSON documents (RFC-0036 gate 4).

Policies, branch-key records, quorum share requests and releases, and the
command line's configuration files raise only their documented errors.
"""

from __future__ import annotations

import sys

from cryptography_suite import Policy
from cryptography_suite.cli.config import UsageError, parse_json
from cryptography_suite.providers.hierarchical import BranchKeyRecord
from cryptography_suite.providers.quorum import RecoveryCeremony, ShareRequest

CEREMONY = RecoveryCeremony()


def seeds() -> list[bytes]:
    return [
        Policy().to_json(),
        b'{"schema_version": 1, "branch_id": "tenant-a", "version": "1"}',
        b'{"a": [1, 2.5, "x", null, true, {"b": []}]}',
    ]


def test_one_input(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    try:
        Policy.from_json(data)
    except (ValueError, TypeError):
        pass
    try:
        BranchKeyRecord.from_json(text)
    except (ValueError, TypeError):
        pass
    try:
        ShareRequest.from_json(text)
    except ValueError:
        pass
    try:
        CEREMONY.accept(text)
    except ValueError:
        pass
    try:
        parse_json(data, "fuzz input")
    except UsageError:
        pass


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
