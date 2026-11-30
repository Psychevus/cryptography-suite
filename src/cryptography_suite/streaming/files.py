"""Public file-path convenience for the failure-atomic filesystem sink.

RFC-0004 and RFC-0007 place file output behind ``TransactionalSink``: bytes
are staged under an owned temporary name in the destination directory and
published atomically only by ``commit``. This factory applies the policy's
overwrite authority and resource bounds, so callers never configure the
internal sink directly. The filesystem module is imported lazily, keeping
package import free of filesystem machinery.
"""

from __future__ import annotations

import io
import os
from collections.abc import Mapping
from dataclasses import asdict
from types import MappingProxyType
from typing import BinaryIO, Final

from .._internal import limits as hard
from ..policy import Policy
from .sinks import TransactionalSink

_HARD_MAX_WRITE_SIZE: Final = 4 * hard.MIB
_HARD_MAX_TOTAL_BYTES: Final = hard.TIB
_RECORD_OVERHEAD: Final = 5 + 16
_PREAMBLE_AND_SLACK: Final = 64


def _source_fd(source: object) -> int | None:
    if source is None:
        return None
    fileno = getattr(source, "fileno", None)
    if not callable(fileno):
        return None
    try:
        descriptor = fileno()
    except (OSError, ValueError, io.UnsupportedOperation):
        return None
    return descriptor if type(descriptor) is int and descriptor >= 0 else None


def file_sink(
    *,
    output_root: os.PathLike[str] | str,
    relative_destination: os.PathLike[str] | str,
    policy: Policy,
    overwrite: bool = False,
    source: BinaryIO | None = None,
) -> TransactionalSink:
    """Return a sink that publishes ``relative_destination`` on commit.

    ``output_root`` is a trusted, existing absolute directory;
    ``relative_destination`` is untrusted and must stay below it. Replacing
    an existing file requires both ``overwrite=True`` and
    ``policy.allow_overwrite``. When ``source`` is an open file, a destination
    that is the same file (including through a hard link) is refused, so an
    operation can never destroy its own input. Errors are typed and never
    contain paths. The returned sink also supports ``with`` and aborts on exit
    unless committed.
    """
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a Policy")
    if type(overwrite) is not bool:
        raise TypeError("overwrite must be a bool")

    from .atomic import AtomicFileSink, AtomicSinkOptions

    records = policy.max_stream_bytes // policy.chunk_size + 1
    prefix_bound = (
        policy.max_header_bytes
        + policy.max_recipients * policy.max_recipient_entry_bytes
        + _PREAMBLE_AND_SLACK
    )
    total = policy.max_stream_bytes + records * _RECORD_OVERHEAD + prefix_bound
    max_total_bytes = max(1, min(_HARD_MAX_TOTAL_BYTES, total))
    max_write_size = max(
        1,
        min(
            _HARD_MAX_WRITE_SIZE,
            policy.max_chunk_size + _RECORD_OVERHEAD,
            max_total_bytes,
        ),
    )
    return AtomicFileSink(
        output_root=output_root,
        relative_destination=relative_destination,
        options=AtomicSinkOptions(
            max_write_size=max_write_size,
            max_total_bytes=max_total_bytes,
            policy_allows_overwrite=policy.allow_overwrite,
            overwrite_requested=overwrite,
        ),
        source_fd=_source_fd(source),
    )


def filesystem_capabilities(
    output_root: os.PathLike[str] | str,
) -> Mapping[str, str | bool]:
    """Report the atomic-output guarantees this platform gives under a root.

    The result names each capability the file sink relies on (exclusive
    creation, no-follow opens, atomic publication, durability barriers, link
    detection) and the primitives used, so operators can check a deployment
    before writing to it. Nothing is created or written.
    """
    from .atomic import AtomicFileSink

    return MappingProxyType(asdict(AtomicFileSink.capabilities(output_root)))


__all__ = ["file_sink", "filesystem_capabilities"]
