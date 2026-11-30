"""Internal mutable secret storage with best-effort release.

Python cannot guarantee that secret bytes never exist elsewhere in memory:
the interpreter, the allocator, and native libraries may make copies. This
buffer keeps the copy the SDK owns in a ``bytearray`` that is overwritten when
it is closed, never renders its contents, and refuses serialization.
"""

from __future__ import annotations

from types import TracebackType
from typing import NoReturn


class SecretBytes:
    """A closable secret buffer satisfying the ``SecretBuffer`` protocol."""

    __slots__ = ("__weakref__", "_buffer", "_closed")

    def __init__(self, value: bytes | bytearray | memoryview) -> None:
        self._buffer = bytearray(value)
        self._closed = False

    @classmethod
    def adopt(cls, buffer: bytearray) -> SecretBytes:
        """Take ownership of ``buffer`` without copying it."""
        secret = cls.__new__(cls)
        secret._buffer = buffer
        secret._closed = False
        return secret

    def __len__(self) -> int:
        return len(self._buffer)

    @property
    def closed(self) -> bool:
        return self._closed

    def readonly_view(self) -> memoryview:
        """Return a borrowed read-only view that must not outlive the buffer."""
        if self._closed:
            raise ValueError("secret buffer is closed")
        return memoryview(self._buffer).toreadonly()

    def close(self) -> None:
        if self._closed:
            return
        for index in range(len(self._buffer)):
            self._buffer[index] = 0
        self._closed = True

    def __enter__(self) -> SecretBytes:
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return "SecretBytes(<redacted>)"

    def __reduce__(self) -> NoReturn:
        raise TypeError("secret buffers cannot be serialized")


def wipe(buffer: bytearray) -> None:
    """Overwrite ``buffer`` in place (best effort; see module docstring)."""
    for index in range(len(buffer)):
        buffer[index] = 0


__all__: list[str] = []
