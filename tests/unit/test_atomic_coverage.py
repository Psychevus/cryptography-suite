"""Remaining AtomicFileSink paths: argument guards and fault combinations."""

from __future__ import annotations

import os
import sys
from collections import defaultdict
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from cryptography_suite import ErrorCode
from cryptography_suite._internal.filesystem import (
    FileIdentity,
    FilesystemFailureReason,
    FilesystemOperationError,
    StandardFilesystemOS,
)
from cryptography_suite.streaming.atomic import (
    AtomicFileSink,
    AtomicSinkError,
    AtomicSinkOptions,
    AtomicSinkState,
    CommitOutcome,
)

OVERWRITE = AtomicSinkOptions(policy_allows_overwrite=True, overwrite_requested=True)


class Patched:
    """The real facade with selected methods replaced or failing on a call."""

    def __init__(self, **overrides: Callable[..., Any]) -> None:
        self.base = StandardFilesystemOS()
        self.overrides = overrides
        self.calls: defaultdict[str, int] = defaultdict(int)

    def __getattr__(self, name: str) -> Any:
        target = getattr(self.base, name)
        override = self.overrides.get(name)

        def call(*args: Any, **kwargs: Any) -> Any:
            self.calls[name] += 1
            if override is not None:
                return override(self, target, self.calls[name], *args, **kwargs)
            return target(*args, **kwargs)

        return call


def fail_on(
    call_number: int,
    reason: FilesystemFailureReason = FilesystemFailureReason.CLEANUP_FAILED,
    *,
    exception: BaseException | None = None,
    published: bool = False,
) -> Callable[..., Any]:
    def override(
        fs: Patched, target: Callable[..., Any], number: int, *args: Any, **kwargs: Any
    ) -> Any:
        if number == call_number:
            if exception is not None:
                raise exception
            raise FilesystemOperationError(
                reason, operation="test", published=published
            )
        return target(*args, **kwargs)

    return override


def _sink(
    tmp_path: Path,
    filesystem: Any,
    *,
    options: AtomicSinkOptions | None = None,
) -> AtomicFileSink:
    return AtomicFileSink(
        output_root=tmp_path.absolute(),
        relative_destination="out.bin",
        options=options,
        _filesystem=filesystem,
    )


def test_error_type_rejects_codes_outside_its_family() -> None:
    with pytest.raises(ValueError):
        AtomicSinkError(
            ErrorCode.CANCELLED,
            state=AtomicSinkState.FAILED,
            outcome=CommitOutcome.NOT_PUBLISHED,
        )


@pytest.mark.parametrize(
    ("root", "error"),
    [(7, TypeError), (b"/root", TypeError), ("/root\ud800", ValueError)],
)
def test_root_argument_guards(root: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        AtomicFileSink(output_root=root, relative_destination="x")


@pytest.mark.skipif(os.name != "nt", reason="Windows anchor rules")
def test_windows_unc_and_device_roots_are_refused() -> None:
    for root in ("\\\\server\\share", "\\\\?\\C:\\data"):
        with pytest.raises(ValueError, match="anchor"):
            AtomicFileSink(output_root=root, relative_destination="x")


def test_empty_component_and_option_type_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="empty component"):
        AtomicFileSink(
            output_root=tmp_path.absolute(),
            relative_destination=f"a{os.sep}{os.sep}b",
        )
    with pytest.raises(TypeError):
        AtomicFileSink(
            output_root=tmp_path.absolute(),
            relative_destination="x",
            options="options",  # type: ignore[arg-type]
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem encoding rule")
def test_posix_names_must_encode_in_the_filesystem_encoding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "getfilesystemencoding", lambda: "ascii")
    with pytest.raises(ValueError, match="invalid component"):
        AtomicFileSink(output_root=tmp_path.absolute(), relative_destination="é")


def test_sink_exposes_its_total_bound(tmp_path: Path) -> None:
    sink = AtomicFileSink(
        output_root=tmp_path.absolute(),
        relative_destination="x",
        options=AtomicSinkOptions(max_write_size=2, max_total_bytes=9),
    )
    assert sink.max_total_bytes == 9
    sink.abort()


def test_lease_that_differs_from_inspection_is_refused(tmp_path: Path) -> None:
    (tmp_path / "out.bin").write_bytes(b"original")

    def shifted_lease(
        fs: Patched, target: Callable[..., Any], number: int, *a: Any
    ) -> Any:
        lease = target(*a)
        lease.info = replace(lease.info, identity=FileIdentity(volume=0, file_index=0))
        return lease

    with pytest.raises(AtomicSinkError) as captured:
        _sink(tmp_path, Patched(retain_destination=shifted_lease), options=OVERWRITE)
    assert captured.value.code is ErrorCode.IO_FAILED
    assert (tmp_path / "out.bin").read_bytes() == b"original"


def test_interrupt_during_construction_releases_resources(tmp_path: Path) -> None:
    filesystem = Patched(create_temporary=fail_on(1, exception=KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        _sink(tmp_path, filesystem)
    assert filesystem.calls["close_parent"] == 1
    assert list(tmp_path.iterdir()) == []


def test_failed_construction_tolerates_release_failures(tmp_path: Path) -> None:
    (tmp_path / "out.bin").write_bytes(b"original")
    filesystem = Patched(
        create_temporary=fail_on(1, FilesystemFailureReason.IO_FAILED),
        close_destination=fail_on(1),
        close_parent=fail_on(1),
    )
    with pytest.raises(AtomicSinkError) as captured:
        _sink(tmp_path, filesystem, options=OVERWRITE)
    assert captured.value.code is ErrorCode.IO_FAILED
    assert filesystem.calls["close_destination"] == 1
    assert filesystem.calls["close_parent"] == 1
    # Release the parent handle the failed close left open (Windows keeps
    # directory handles that would otherwise block tmp_path cleanup).
    assert (tmp_path / "out.bin").read_bytes() == b"original"


def test_interrupt_after_promotion_reports_uncertain_publication(
    tmp_path: Path,
) -> None:
    sink = _sink(
        tmp_path, Patched(fsync_directory=fail_on(1, exception=KeyboardInterrupt()))
    )
    sink.write(b"payload")
    with pytest.raises(KeyboardInterrupt):
        sink.commit()
    assert sink.state is AtomicSinkState.PUBLICATION_UNCERTAIN
    assert sink.outcome is CommitOutcome.PUBLISHED_DURABILITY_UNCERTAIN
    # Abort releases the handles (Windows holds the published file without
    # sharing until then) and never claims the publication was undone.
    sink.abort()
    assert sink.state is AtomicSinkState.PUBLICATION_UNCERTAIN
    assert (tmp_path / "out.bin").read_bytes() == b"payload"


def test_uncertain_publication_with_close_failure_is_cleanup_incomplete(
    tmp_path: Path,
) -> None:
    filesystem = Patched(
        fsync_directory=fail_on(
            1, FilesystemFailureReason.DURABILITY_FAILED, published=True
        ),
        close_temporary=fail_on(1),
    )
    sink = _sink(tmp_path, filesystem)
    sink.write(b"payload")
    with pytest.raises(AtomicSinkError) as captured:
        sink.commit()
    assert captured.value.state is AtomicSinkState.CLEANUP_INCOMPLETE
    assert captured.value.outcome is CommitOutcome.CLEANUP_INCOMPLETE
    sink.abort()
    assert (tmp_path / "out.bin").read_bytes() == b"payload"


@pytest.mark.parametrize(
    "failing", ["close_temporary", "close_destination", "close_parent"]
)
def test_abort_reports_each_release_failure_and_can_be_retried(
    tmp_path: Path,
    failing: str,
) -> None:
    (tmp_path / "out.bin").write_bytes(b"original")
    filesystem = Patched(**{failing: fail_on(1)})
    sink = _sink(tmp_path, filesystem, options=OVERWRITE)
    sink.write(b"staged")
    with pytest.raises(AtomicSinkError) as captured:
        sink.abort()
    assert captured.value.state is AtomicSinkState.CLEANUP_INCOMPLETE
    sink.abort()
    assert sink.state is AtomicSinkState.ABORTED
    assert (tmp_path / "out.bin").read_bytes() == b"original"


def test_retained_destination_that_changes_type_blocks_publication(
    tmp_path: Path,
) -> None:
    (tmp_path / "out.bin").write_bytes(b"original")

    def as_directory(
        fs: Patched, target: Callable[..., Any], number: int, *a: Any
    ) -> Any:
        return replace(target(*a), is_directory=True)

    sink = _sink(
        tmp_path, Patched(revalidate_destination=as_directory), options=OVERWRITE
    )
    sink.write(b"replacement")
    with pytest.raises(AtomicSinkError) as captured:
        sink.commit()
    assert captured.value.outcome is CommitOutcome.NOT_PUBLISHED
    sink.abort()
    assert (tmp_path / "out.bin").read_bytes() == b"original"


def test_internal_invariant_guards(tmp_path: Path) -> None:
    sink = AtomicFileSink(output_root=tmp_path.absolute(), relative_destination="x")
    temporary, parent = sink._temporary, sink._parent
    sink._temporary = None
    with pytest.raises(AtomicSinkError) as missing_temporary:
        sink.write(b"x")
    assert missing_temporary.value.code is ErrorCode.INTERNAL_ERROR
    sink._temporary, sink._parent = temporary, None
    with pytest.raises(AtomicSinkError) as missing_parent:
        sink.commit()
    assert missing_parent.value.code is ErrorCode.INTERNAL_ERROR
    sink._parent = parent
    sink._state = AtomicSinkState.OPEN
    assert temporary is not None and parent is not None
    # Release the temporary while the parent is open (POSIX unlinks relative
    # to it), then let abort release the parent with no temporary left.
    filesystem = StandardFilesystemOS()
    filesystem.close_temporary(temporary)
    filesystem.unlink_temporary(parent, temporary)
    sink._temporary = None
    sink.abort()
    assert sink.state is AtomicSinkState.ABORTED
    assert parent.closed
    assert list(tmp_path.iterdir()) == []
