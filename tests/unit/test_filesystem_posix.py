"""POSIX facade failure paths, injected at the os-module boundary."""

from __future__ import annotations

import contextlib
import errno
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

if os.name != "posix":
    pytest.skip("POSIX facade", allow_module_level=True)

from cryptography_suite._internal import filesystem as fs_module
from cryptography_suite._internal.filesystem import (
    FilesystemFailureReason,
    FilesystemOperationError,
    OwnedTemporary,
    ParentDirectory,
    StandardFilesystemOS,
)

Staged = tuple[StandardFilesystemOS, ParentDirectory, OwnedTemporary]


@pytest.fixture
def staged(tmp_path: Path) -> Iterator[Staged]:
    filesystem = StandardFilesystemOS()
    parent = filesystem.open_parent(str(tmp_path.absolute()), ())
    temporary = filesystem.create_temporary(parent)
    yield filesystem, parent, temporary
    with contextlib.suppress(FilesystemOperationError):
        filesystem.close_temporary(temporary)
    with contextlib.suppress(FilesystemOperationError):
        filesystem.unlink_temporary(parent, temporary)
    with contextlib.suppress(FilesystemOperationError):
        filesystem.close_parent(parent)


def _reason(error: pytest.ExceptionInfo[FilesystemOperationError]) -> str:
    return error.value.reason.value


def once(
    real: Callable[..., Any],
    exception: BaseException,
    *,
    run_real_first: bool = False,
) -> Callable[..., Any]:
    """Fail the first call (optionally after doing the real work)."""
    state = {"failed": False}

    def call(*args: Any, **kwargs: Any) -> Any:
        if not state["failed"]:
            state["failed"] = True
            if run_real_first:
                real(*args, **kwargs)
            raise exception
        return real(*args, **kwargs)

    return call


EIO = OSError(errno.EIO, "Input/output error")


def test_root_must_be_a_private_directory(tmp_path: Path) -> None:
    regular = tmp_path / "file"
    regular.write_bytes(b"x")
    with pytest.raises(FilesystemOperationError) as not_directory:
        fs_module._validate_secure_posix_directory(os.stat(regular))
    assert _reason(not_directory) == "invalid_root"
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o775)
    with pytest.raises(FilesystemOperationError) as writable:
        StandardFilesystemOS().open_parent(str(tmp_path.absolute()), ("shared",))
    assert _reason(writable) == "permission_unverified"


def test_directory_verification_failures_are_typed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "fstat", once(os.fstat, EIO))
    with pytest.raises(FilesystemOperationError) as captured:
        StandardFilesystemOS().open_parent(str(tmp_path.absolute()), ())
    assert _reason(captured) == "io_failed"


def test_parent_cleanup_tolerates_close_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(fd: int) -> None:
        raise FilesystemOperationError(
            FilesystemFailureReason.PERMISSION_UNVERIFIED, operation="test"
        )

    monkeypatch.setattr(
        StandardFilesystemOS, "_verify_posix_directory", staticmethod(refuse)
    )
    monkeypatch.setattr(os, "close", once(os.close, EIO, run_real_first=True))
    with pytest.raises(FilesystemOperationError) as captured:
        StandardFilesystemOS().open_parent(str(tmp_path.absolute()), ())
    assert _reason(captured) == "permission_unverified"


@pytest.mark.parametrize("target", ["parent", "temporary", "lease"])
def test_close_failures_are_reported(
    staged: Staged,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
) -> None:
    filesystem, parent, temporary = staged
    (tmp_path / "existing.bin").write_bytes(b"x")
    lease = filesystem.retain_destination(parent, "existing.bin")
    assert lease is not None
    closes: dict[str, Callable[[], object]] = {
        "parent": lambda: filesystem.close_parent(parent),
        "temporary": lambda: filesystem.close_temporary(temporary),
        "lease": lambda: filesystem.close_destination(lease),
    }
    with monkeypatch.context() as patch:
        patch.setattr(os, "close", once(os.close, EIO, run_real_first=True))
        with pytest.raises(FilesystemOperationError) as captured:
            closes[target]()
    assert _reason(captured) == "cleanup_failed"
    filesystem.close_destination(lease)


def test_retaining_a_symlink_is_unsafe(staged: Staged, tmp_path: Path) -> None:
    filesystem, parent, _ = staged
    (tmp_path / "target.bin").write_bytes(b"x")
    (tmp_path / "link.bin").symlink_to(tmp_path / "target.bin")
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.retain_destination(parent, "link.bin")
    assert _reason(captured) == "destination_unsafe"


def test_retaining_a_fifo_is_unsafe_and_releases_it(
    staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A FIFO that races into the name after inspection must neither block
    # the open nor be leased; its descriptor is closed before the refusal.
    filesystem, parent, _ = staged
    os.mkfifo(tmp_path / "pipe", 0o600)  # type: ignore[attr-defined,unused-ignore]
    opened: list[int] = []
    closed: list[int] = []
    real_open, real_close = os.open, os.close

    def recording_open(*args: Any, **kwargs: Any) -> int:
        fd = real_open(*args, **kwargs)
        opened.append(fd)
        return fd

    def recording_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", recording_open)
        patch.setattr(os, "close", recording_close)
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.retain_destination(parent, "pipe")
    assert _reason(captured) == "destination_unsafe"
    assert len(opened) == 1
    assert closed == opened


@pytest.mark.parametrize("failure", [EIO, KeyboardInterrupt()])
def test_retain_closes_its_descriptor_when_fstat_fails(
    staged: Staged,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: BaseException,
) -> None:
    filesystem, parent, _ = staged
    (tmp_path / "existing.bin").write_bytes(b"x")
    closed: list[int] = []
    real_close = os.close

    def tracking_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "close", tracking_close)
    monkeypatch.setattr(os, "fstat", once(os.fstat, failure))
    with pytest.raises((FilesystemOperationError, KeyboardInterrupt)):
        filesystem.retain_destination(parent, "existing.bin")
    assert len(closed) == 1


def test_retained_descriptor_revalidation_failure(
    staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    filesystem, parent, _ = staged
    (tmp_path / "existing.bin").write_bytes(b"x")
    lease = filesystem.retain_destination(parent, "existing.bin")
    assert lease is not None
    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", once(os.fstat, EIO))
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.revalidate_destination(lease)
    assert _reason(captured) == "identity_mismatch"
    filesystem.close_destination(lease)


@pytest.mark.parametrize(
    ("function", "operation", "reason"),
    [
        ("write", "write", "io_failed"),
        ("fsync", "fsync_file", "durability_failed"),
        ("stat", "revalidate_temporary", "identity_mismatch"),
        ("fsync", "fsync_directory", "durability_failed"),
    ],
)
def test_io_failures_are_typed(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
    function: str,
    operation: str,
    reason: str,
) -> None:
    filesystem, parent, temporary = staged
    calls: dict[str, Callable[[], object]] = {
        "write": lambda: filesystem.write(temporary, memoryview(b"x")),
        "fsync_file": lambda: filesystem.fsync_file(temporary),
        "revalidate_temporary": lambda: filesystem.revalidate_temporary(
            parent, temporary
        ),
        "fsync_directory": lambda: filesystem.fsync_directory(parent, temporary),
    }
    monkeypatch.setattr(os, function, once(getattr(os, function), EIO))
    with pytest.raises(FilesystemOperationError) as captured:
        calls[operation]()
    assert _reason(captured) == reason


def test_interrupted_write_is_left_to_the_caller(
    staged: Staged, monkeypatch: pytest.MonkeyPatch
) -> None:
    filesystem, _, temporary = staged
    monkeypatch.setattr(os, "write", once(os.write, InterruptedError()))
    with pytest.raises(InterruptedError):
        filesystem.write(temporary, memoryview(b"x"))


@pytest.mark.parametrize(
    ("errno_value", "reason"),
    [(errno.EXDEV, "capability_unavailable"), (errno.EIO, "io_failed")],
)
@pytest.mark.parametrize("operation", ["link", "replace"])
def test_publication_failures_are_classified(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
    errno_value: int,
    reason: str,
    operation: str,
) -> None:
    filesystem, parent, temporary = staged
    monkeypatch.setattr(
        os, operation, once(getattr(os, operation), OSError(errno_value, "x"))
    )
    publish = (
        filesystem.publish_no_overwrite
        if operation == "link"
        else filesystem.publish_overwrite
    )
    with pytest.raises(FilesystemOperationError) as captured:
        publish(parent, temporary, "out.bin")
    assert _reason(captured) == reason
    assert temporary.published is False


def test_failed_staging_unlink_after_link_reports_publication(
    staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    filesystem, parent, temporary = staged
    monkeypatch.setattr(os, "unlink", once(os.unlink, EIO))
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.publish_no_overwrite(parent, temporary, "out.bin")
    assert _reason(captured) == "cleanup_failed"
    assert captured.value.published is True
    assert temporary.published is True
    assert (tmp_path / "out.bin").exists()
    filesystem.close_temporary(temporary)
    filesystem.unlink_temporary(parent, temporary)
    temporary.published = False


@pytest.mark.parametrize("function", ["stat", "unlink"])
def test_unlink_failures_are_reported(
    staged: Staged, monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    filesystem, parent, temporary = staged
    filesystem.close_temporary(temporary)
    monkeypatch.setattr(
        os, function, once(getattr(os, function), PermissionError(13, "x"))
    )
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.unlink_temporary(parent, temporary)
    assert _reason(captured) == "cleanup_failed"


class TestTemporaryCreation:
    def test_open_failure(
        self, staged: Staged, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, _ = staged
        monkeypatch.setattr(os, "open", once(os.open, PermissionError(13, "x")))
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.create_temporary(parent)
        assert _reason(captured) == "io_failed"

    def test_unexpected_link_count(
        self, staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, temporary = staged
        real_fstat = os.fstat

        def linked(fd: int) -> os.stat_result:
            result = real_fstat(fd)
            values = list(result)
            values[stat.ST_NLINK] = 2
            return os.stat_result(values)

        monkeypatch.setattr(os, "fstat", linked)
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.create_temporary(parent)
        assert _reason(captured) == "permission_unverified"
        monkeypatch.undo()
        assert {path.name for path in tmp_path.iterdir()} == {temporary.name}

    def test_interrupt_cleanup_tolerates_failures(
        self, staged: Staged, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, _ = staged
        monkeypatch.setattr(os, "fchmod", once(vars(os)["fchmod"], KeyboardInterrupt()))
        monkeypatch.setattr(os, "close", once(os.close, EIO, run_real_first=True))
        monkeypatch.setattr(os, "unlink", once(os.unlink, EIO, run_real_first=True))
        with pytest.raises(KeyboardInterrupt):
            filesystem.create_temporary(parent)


def test_capability_probe_requires_every_primitive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "supports_dir_fd", set())
    report = StandardFilesystemOS().capabilities(str(tmp_path))
    assert report.fully_supported is False
    assert report.no_overwrite_primitive == "linkat"
