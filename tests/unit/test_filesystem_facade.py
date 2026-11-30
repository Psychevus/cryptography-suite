"""Platform-neutral contract of the private filesystem facade."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from cryptography_suite._internal import filesystem as fs_module
from cryptography_suite._internal.filesystem import (
    DestinationInfo,
    DestinationLease,
    FileIdentity,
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


def test_error_message_names_only_the_operation() -> None:
    error = FilesystemOperationError(
        FilesystemFailureReason.IO_FAILED, operation="write"
    )
    assert str(error) == "filesystem write failed safely"
    assert error.published is False


def test_open_parent_refuses_an_unsupported_capability_report(tmp_path: Path) -> None:
    filesystem = StandardFilesystemOS()
    real = filesystem.capabilities
    filesystem.capabilities = lambda root: replace(real(root), file_fsync=False)  # type: ignore[method-assign]
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.open_parent(str(tmp_path.absolute()), ())
    assert _reason(captured) == "capability_unavailable"


@pytest.mark.parametrize("descriptor", [-1, "3", 99_999])
def test_source_identity_rejects_invalid_descriptors(descriptor: object) -> None:
    with pytest.raises(FilesystemOperationError) as captured:
        StandardFilesystemOS().source_identity(descriptor)  # type: ignore[arg-type]
    assert _reason(captured) == "io_failed"


def test_destination_queries_for_absent_and_unusable_names(staged: Staged) -> None:
    filesystem, parent, _ = staged
    assert filesystem.inspect_destination(parent, "absent.bin") is None
    assert filesystem.retain_destination(parent, "absent.bin") is None
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.inspect_destination(parent, "n" * 300)
    assert _reason(captured) == "io_failed"


def test_lease_without_handle_or_closed_cannot_be_revalidated() -> None:
    filesystem = StandardFilesystemOS()
    info = DestinationInfo(
        identity=FileIdentity(1, 2),
        link_count=1,
        is_directory=False,
        is_link=False,
        is_regular=True,
    )
    for lease in (
        DestinationLease(info=info),
        DestinationLease(info=info, closed=True),
    ):
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.revalidate_destination(lease)
        assert _reason(captured) == "identity_mismatch"
    closed = DestinationLease(info=info, closed=True)
    filesystem.close_destination(closed)
    assert closed.closed is True


def test_temporary_name_collisions_are_bounded(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filesystem, parent, temporary = staged
    taken = temporary.name.removeprefix(".cs4a-")
    monkeypatch.setattr(
        fs_module, "secrets", SimpleNamespace(token_hex=lambda size: taken)
    )
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.create_temporary(parent)
    assert _reason(captured) == "io_failed"


def test_closed_handles_are_refused_and_double_close_is_harmless(
    staged: Staged,
) -> None:
    filesystem, parent, temporary = staged
    filesystem.close_temporary(temporary)
    filesystem.close_temporary(temporary)
    with pytest.raises(FilesystemOperationError) as write_error:
        filesystem.write(temporary, memoryview(b"x"))
    assert _reason(write_error) == "cleanup_failed"
    filesystem.unlink_temporary(parent, temporary)
    filesystem.close_parent(parent)
    filesystem.close_parent(parent)
    with pytest.raises(FilesystemOperationError):
        StandardFilesystemOS._posix_parent_fd(parent)
    with pytest.raises(FilesystemOperationError):
        StandardFilesystemOS._posix_temporary_fd(temporary)


def test_identity_mismatch_is_detected_for_owned_names(staged: Staged) -> None:
    filesystem, parent, temporary = staged
    real_identity = temporary.identity
    temporary.identity = FileIdentity(volume=0, file_index=0)
    with pytest.raises(FilesystemOperationError) as revalidate:
        filesystem.revalidate_temporary(parent, temporary)
    assert _reason(revalidate) == "identity_mismatch"
    filesystem.close_temporary(temporary)
    with pytest.raises(FilesystemOperationError) as unlink:
        filesystem.unlink_temporary(parent, temporary)
    assert _reason(unlink) == "identity_mismatch"
    temporary.identity = real_identity


def test_no_overwrite_publication_refuses_an_existing_name(
    staged: Staged,
    tmp_path: Path,
) -> None:
    filesystem, parent, temporary = staged
    (tmp_path / "taken.bin").write_bytes(b"winner")
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.publish_no_overwrite(parent, temporary, "taken.bin")
    assert _reason(captured) == "destination_exists"
    assert temporary.published is False
    assert (tmp_path / "taken.bin").read_bytes() == b"winner"


class TestUnknownPlatform:
    """Every operation fails closed on a platform the facade does not know."""

    def test_capabilities_report_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(os, "name", "java")
        report = StandardFilesystemOS().capabilities(str(tmp_path))
        assert report.platform == "java"
        assert report.fully_supported is False

    def test_operations_fail_closed(
        self, staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, temporary = staged
        supported = filesystem.capabilities(str(tmp_path.absolute()))
        lease_info = DestinationInfo(
            identity=FileIdentity(1, 1),
            link_count=1,
            is_directory=False,
            is_link=False,
            is_regular=True,
        )
        lease = DestinationLease(info=lease_info, posix_fd=None)
        operations: list[Callable[[], object]] = [
            lambda: filesystem.inspect_destination(parent, "x"),
            lambda: filesystem.retain_destination(parent, "x"),
            lambda: filesystem.revalidate_destination(lease),
            lambda: filesystem.create_temporary(parent),
            lambda: filesystem.write(temporary, memoryview(b"x")),
            lambda: filesystem.fsync_file(temporary),
            lambda: filesystem.revalidate_temporary(parent, temporary),
            lambda: filesystem.publish_no_overwrite(parent, temporary, "x"),
            lambda: filesystem.publish_overwrite(parent, temporary, "x"),
            lambda: filesystem.fsync_directory(parent, temporary),
            lambda: filesystem.unlink_temporary(parent, temporary),
            lambda: filesystem.source_identity(0),
        ]
        with monkeypatch.context() as patch:
            patch.setattr(os, "name", "java")
            filesystem.capabilities = lambda root: supported  # type: ignore[method-assign]
            with pytest.raises(FilesystemOperationError):
                filesystem.open_parent(str(tmp_path), ())
            for operation in operations:
                with pytest.raises(FilesystemOperationError):
                    operation()
