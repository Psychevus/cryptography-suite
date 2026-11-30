"""Findings of the automated Codex review of the v4 pull requests.

Each test reproduces one finding and fails on the code the review saw:

- #197 P1: two sinks overwriting one file both passed the identity check
  before either replaced it, and both reported success.
- #197 P2: a root spelled with a trailing separator or "." made its last
  component an intermediate one, so a linked root was followed.
- #198 P2: an exception raised by a caller's sink reached the caller
  unchanged, outside the typed and redacted error contract.

The fourth, the release workflow's changelog check (#199 P2), is checked
where the workflow is: ``test_release_changelog_check_needs_the_exact_version``.
"""

from __future__ import annotations

import io
import os
import re
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from fake_provider import FakeKeyProvider

from cryptography_suite import (
    CryptographySuiteError,
    EncryptionContext,
    ErrorCode,
    Policy,
    Protector,
)
from cryptography_suite._internal.filesystem import StandardFilesystemOS
from cryptography_suite.errors import OperationalError
from cryptography_suite.streaming import atomic
from cryptography_suite.streaming.atomic import (
    AtomicFileSink,
    AtomicSinkError,
    AtomicSinkOptions,
    AtomicSinkState,
    CommitOutcome,
)

ROOT = Path(__file__).resolve().parents[2]
CONTEXT = EncryptionContext({"tenant": "acme"}, purpose="review")
OVERWRITE = AtomicSinkOptions(policy_allows_overwrite=True, overwrite_requested=True)


class _BeforePublishing:
    """The real filesystem, running ``hook`` just before an overwrite."""

    def __init__(self, hook: Any) -> None:
        self.base = StandardFilesystemOS()
        self.hook = hook

    def __getattr__(self, name: str) -> Any:
        target = getattr(self.base, name)
        if name != "publish_overwrite":
            return target

        def publish(*args: Any, **kwargs: Any) -> Any:
            self.hook()
            return target(*args, **kwargs)

        return publish


def test_concurrent_overwrites_of_one_file_cannot_both_succeed(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "result.bin"
    destination.write_bytes(b"original")
    outcome: dict[str, Any] = {}
    second = AtomicFileSink(
        output_root=tmp_path.absolute(),
        relative_destination="result.bin",
        options=OVERWRITE,
    )

    def commit_second() -> None:
        try:
            second.commit()
            outcome["second"] = "committed"
        except AtomicSinkError as error:
            outcome["second"] = error

    def race() -> None:
        # The first sink has passed every check and is about to replace the
        # file; the second commits now, in another thread.
        thread = threading.Thread(target=commit_second)
        thread.start()
        thread.join(0.5)
        outcome["second_waited"] = thread.is_alive()
        outcome["thread"] = thread

    first = AtomicFileSink(
        output_root=tmp_path.absolute(),
        relative_destination="result.bin",
        options=OVERWRITE,
        _filesystem=_BeforePublishing(race),
    )
    first.write(b"first")
    second.write(b"second")
    first.commit()
    outcome["thread"].join()

    assert outcome["second_waited"]
    assert first.state is AtomicSinkState.COMMITTED
    error = outcome["second"]
    assert isinstance(error, AtomicSinkError)
    assert error.outcome is CommitOutcome.NOT_PUBLISHED
    assert destination.read_bytes() == b"first"
    assert atomic._PUBLICATIONS == {}


def test_trailing_separators_are_dropped_and_dot_components_refused(
    tmp_path: Path,
) -> None:
    root = str(tmp_path.absolute())
    assert atomic._validate_root(root + os.sep) == root
    assert atomic._validate_root(root + os.sep + os.sep) == root
    anchor = os.path.abspath(os.sep)
    assert atomic._validate_root(anchor) == anchor
    for spelling in (os.sep + ".", os.sep + "." + os.sep, os.sep + ".."):
        with pytest.raises(ValueError, match="'.' or '..'"):
            atomic._validate_root(root + spelling)
    with pytest.raises(ValueError, match="'.' or '..'"):
        atomic._validate_root(os.path.join(root, "..", tmp_path.name))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symbolic links")
@pytest.mark.parametrize("suffix", ["", "/", "//"])
def test_a_linked_root_is_refused_however_it_is_spelled(
    tmp_path: Path, suffix: str
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(AtomicSinkError):
        AtomicFileSink(
            output_root=str(link.absolute()) + suffix,
            relative_destination="result.bin",
        )
    assert list(target.iterdir()) == []


class _Sink:
    max_write_size = 1 << 20

    def __init__(self, fail_in: str, error: BaseException) -> None:
        self.fail_in = fail_in
        self.error = error
        self.aborted = False

    def write(self, chunk: bytes) -> None:
        del chunk
        if self.fail_in == "write":
            raise self.error

    def commit(self) -> None:
        if self.fail_in == "commit":
            raise self.error

    def abort(self) -> None:
        self.aborted = True


def _protector() -> Protector:
    provider = FakeKeyProvider("test.kms")
    return Protector(
        provider=provider, policy=Policy(), primary_key=provider.add_key("k")
    )


@pytest.mark.parametrize("fail_in", ["write", "commit"])
def test_a_sinks_own_failure_is_typed_and_redacted(fail_in: str) -> None:
    sink = _Sink(fail_in, OSError("/srv/customers/acme/token-4f2a"))
    with pytest.raises(OperationalError) as raised:
        _protector().seal_stream(io.BytesIO(b"data"), sink, context=CONTEXT)
    assert raised.value.code is ErrorCode.IO_FAILED
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__
    assert "token-4f2a" not in str(raised.value) + repr(raised.value)
    assert sink.aborted


@pytest.mark.parametrize("fail_in", ["write", "commit"])
def test_a_sinks_sdk_error_passes_unchanged(fail_in: str) -> None:
    refusal = OperationalError(ErrorCode.OUTPUT_EXISTS)
    sink = _Sink(fail_in, refusal)
    with pytest.raises(CryptographySuiteError) as raised:
        _protector().seal_stream(io.BytesIO(b"data"), sink, context=CONTEXT)
    assert raised.value is refusal


def test_release_changelog_check_needs_the_exact_version() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )
    line = next(
        text.strip()
        for text in workflow.splitlines()
        if text.strip().startswith("pattern = rf")
    )
    template = line.removeprefix("pattern = rf").strip('"')

    def entry_for(version: str, changelog: str) -> bool:
        pattern = template.replace("{escaped}", re.escape(version))
        return re.search(pattern, changelog, flags=re.MULTILINE) is not None

    assert entry_for("4.0.0b1", "## [4.0.0b1] - 2026-11-30")
    assert entry_for("4.0.0b1", "## [Unreleased] - 4.0.0b1")
    assert entry_for("4.0.0", "## [4.0.0] - 2027-01-01")
    assert not entry_for("4.0.0", "## [4.0.0rc1] - 2026-12-01")
    assert not entry_for("4.0.0", "## [4.0.01]")
    assert not entry_for("4.0.0", "## [Unreleased] - 4.0.0.dev0")
    assert not entry_for("4.0.0b1", "## [4.0.0b10] - 2027-01-01")
