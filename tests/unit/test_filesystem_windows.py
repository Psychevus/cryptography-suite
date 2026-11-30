"""Windows facade failure paths, injected at the Win32 API boundary."""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

if os.name != "nt":
    pytest.skip("Windows facade", allow_module_level=True)

from cryptography_suite._internal import filesystem as fs_module
from cryptography_suite._internal.filesystem import (
    FilesystemOperationError,
    OwnedTemporary,
    ParentDirectory,
    StandardFilesystemOS,
)

Staged = tuple[StandardFilesystemOS, ParentDirectory, OwnedTemporary]
KERNEL32: Any = vars(fs_module)["_KERNEL32"]
ADVAPI32: Any = vars(fs_module)["_ADVAPI32"]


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


def _really_close_but_report_failure() -> Callable[[int], int]:
    real = KERNEL32.CloseHandle

    def close(handle: int) -> int:
        real(handle)
        return 0

    return close


def _reason(error: pytest.ExceptionInfo[FilesystemOperationError]) -> str:
    return error.value.reason.value


class TestLocalNtfsProbe:
    def test_accepts_the_local_test_volume(self, tmp_path: Path) -> None:
        probe = vars(StandardFilesystemOS)["_windows_root_is_local_ntfs"]
        assert probe(StandardFilesystemOS(), str(tmp_path.absolute())) is True

    @pytest.mark.parametrize("root", ["\\\\server\\share\\x", "\\rooted-without-drive"])
    def test_rejects_unanchored_or_remote_roots(self, root: str) -> None:
        assert StandardFilesystemOS().capabilities(root).fully_supported is False

    @pytest.mark.parametrize(
        ("function", "replacement"),
        [
            ("GetVolumePathNameW", lambda *args: 0),
            ("GetDriveTypeW", lambda *args: 4),
            ("CreateFileW", lambda *args: vars(fs_module)["_INVALID_HANDLE_VALUE"]),
            ("GetVolumeInformationByHandleW", lambda *args: 0),
        ],
    )
    def test_rejects_when_a_probe_step_fails(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        function: str,
        replacement: Callable[..., Any],
    ) -> None:
        monkeypatch.setattr(KERNEL32, function, replacement)
        assert (
            StandardFilesystemOS().capabilities(str(tmp_path)).fully_supported is False
        )

    def test_rejects_a_remote_volume_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def remote(root: str, buffer: Any, size: int) -> int:
            buffer.value = "\\\\server\\share\\"
            return 1

        monkeypatch.setattr(KERNEL32, "GetVolumePathNameW", remote)
        assert (
            StandardFilesystemOS().capabilities(str(tmp_path)).fully_supported is False
        )

    def test_rejects_a_non_ntfs_filesystem(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fat(handle: int, *args: Any) -> int:
            args[-2].value = "FAT32"
            return 1

        monkeypatch.setattr(KERNEL32, "GetVolumeInformationByHandleW", fat)
        assert (
            StandardFilesystemOS().capabilities(str(tmp_path)).fully_supported is False
        )


def test_failed_handle_closes_are_reported(
    staged: Staged,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filesystem, parent, temporary = staged
    (tmp_path / "existing.bin").write_bytes(b"x")
    lease = filesystem.retain_destination(parent, "existing.bin")
    assert lease is not None
    monkeypatch.setattr(KERNEL32, "CloseHandle", _really_close_but_report_failure())
    closes: tuple[Callable[[], object], ...] = (
        lambda: filesystem.close_destination(lease),
        lambda: filesystem.close_temporary(temporary),
        lambda: filesystem.close_parent(parent),
    )
    for close in closes:
        with pytest.raises(FilesystemOperationError) as captured:
            close()
        assert _reason(captured) == "cleanup_failed"


def test_interrupt_while_describing_a_retained_destination_closes_it(
    staged: Staged,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filesystem, parent, _ = staged
    (tmp_path / "existing.bin").write_bytes(b"x")

    def interrupted(handle: int) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(filesystem, "_windows_destination_info", interrupted)
    with pytest.raises(KeyboardInterrupt):
        filesystem.retain_destination(parent, "existing.bin")
    (tmp_path / "existing.bin").unlink()


@pytest.mark.parametrize(
    ("function", "operation", "reason"),
    [
        ("WriteFile", "write", "io_failed"),
        ("FlushFileBuffers", "fsync_file", "durability_failed"),
        ("FlushFileBuffers", "fsync_directory", "durability_failed"),
    ],
)
def test_win32_io_failures_are_typed(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
    function: str,
    operation: str,
    reason: str,
) -> None:
    filesystem, parent, temporary = staged
    monkeypatch.setattr(KERNEL32, function, lambda *args: 0)
    calls: dict[str, Callable[[], object]] = {
        "write": lambda: filesystem.write(temporary, memoryview(b"x")),
        "fsync_file": lambda: filesystem.fsync_file(temporary),
        "fsync_directory": lambda: filesystem.fsync_directory(parent, temporary),
    }
    with pytest.raises(FilesystemOperationError) as captured:
        calls[operation]()
    assert _reason(captured) == reason


def test_empty_write_is_a_no_op(staged: Staged) -> None:
    filesystem, _, temporary = staged
    assert filesystem.write(temporary, memoryview(b"")) == 0


def test_temporary_revalidation_requires_the_name(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filesystem, parent, temporary = staged
    monkeypatch.setattr(filesystem, "_windows_open_existing", lambda *a, **k: None)
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.revalidate_temporary(parent, temporary)
    assert _reason(captured) == "identity_mismatch"


def test_unlink_of_a_published_temporary_is_a_no_op(staged: Staged) -> None:
    filesystem, parent, temporary = staged
    temporary.published = True
    filesystem.unlink_temporary(parent, temporary)
    temporary.published = False


def test_failed_delete_is_reported(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    filesystem, parent, temporary = staged
    filesystem.close_temporary(temporary)
    monkeypatch.setattr(KERNEL32, "DeleteFileW", lambda path: 0)
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.unlink_temporary(parent, temporary)
    assert _reason(captured) == "cleanup_failed"


class TestTemporaryCreation:
    def test_security_descriptor_failure(
        self, staged: Staged, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, _ = staged
        monkeypatch.setattr(
            ADVAPI32,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            lambda *args: 0,
        )
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.create_temporary(parent)
        assert _reason(captured) == "capability_unavailable"

    def test_missing_directory(self, tmp_path: Path) -> None:
        orphan = ParentDirectory(path=str(tmp_path / "missing" / "dir"))
        with pytest.raises(FilesystemOperationError) as captured:
            StandardFilesystemOS().create_temporary(orphan)
        assert _reason(captured) == "io_failed"

    def test_unverifiable_dacl_removes_the_file(
        self, staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, temporary = staged
        monkeypatch.setattr(
            StandardFilesystemOS,
            "_windows_has_owner_only_dacl",
            staticmethod(lambda h: False),
        )
        with pytest.raises(FilesystemOperationError) as captured:
            filesystem.create_temporary(parent)
        assert _reason(captured) == "permission_unverified"
        assert {path.name for path in tmp_path.iterdir()} == {temporary.name}

    def test_interrupt_removes_the_file(
        self, staged: Staged, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        filesystem, parent, temporary = staged

        def interrupted(handle: int) -> Any:
            raise KeyboardInterrupt

        monkeypatch.setattr(
            StandardFilesystemOS, "_windows_handle_info", staticmethod(interrupted)
        )
        with pytest.raises(KeyboardInterrupt):
            filesystem.create_temporary(parent)
        monkeypatch.undo()
        assert {path.name for path in tmp_path.iterdir()} == {temporary.name}


def test_handle_and_dacl_queries_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(FilesystemOperationError) as captured:
        vars(StandardFilesystemOS)["_windows_handle_info"].__func__(0)
    assert _reason(captured) == "io_failed"
    has_dacl = vars(StandardFilesystemOS)["_windows_has_owner_only_dacl"].__func__
    assert has_dacl(0) is False


def test_dacl_rendering_failure_fails_closed(
    staged: Staged,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, _, temporary = staged
    monkeypatch.setattr(
        ADVAPI32, "ConvertSecurityDescriptorToStringSecurityDescriptorW", lambda *a: 0
    )
    has_dacl = vars(StandardFilesystemOS)["_windows_has_owner_only_dacl"].__func__
    assert has_dacl(temporary.windows_handle) is False


def test_invalid_names_are_io_failures(staged: Staged) -> None:
    filesystem, parent, _ = staged
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.inspect_destination(parent, "bad<name")
    assert _reason(captured) == "io_failed"


def test_rename_failure_other_than_existing_is_io_failed(staged: Staged) -> None:
    filesystem, parent, temporary = staged
    with pytest.raises(FilesystemOperationError) as captured:
        filesystem.publish_overwrite(parent, temporary, "missing-dir\\target.bin")
    assert _reason(captured) == "io_failed"


def test_held_parent_directories_cannot_be_swapped(tmp_path: Path) -> None:
    """RFC-0035 SYS-1: while a sink holds its parents, none can be renamed.

    Renaming a held directory and putting a junction in its place would
    otherwise redirect every later path-based step into the junction target.
    """
    root = tmp_path / "shared"
    (root / "drop").mkdir(parents=True)
    filesystem = StandardFilesystemOS()
    parent = filesystem.open_parent(str(root.absolute()), ("drop",))
    try:
        for held in (root / "drop", root):
            with pytest.raises(PermissionError):
                held.rename(held.with_name(held.name + "-moved"))
        # Writing inside the held directories stays possible for others.
        (root / "drop" / "neighbour.txt").write_text("ok", encoding="utf-8")
    finally:
        filesystem.close_parent(parent)
    # Released, the directories can be renamed again.
    (root / "drop").rename(root / "drop-moved")
