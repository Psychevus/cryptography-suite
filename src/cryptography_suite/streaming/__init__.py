"""Public streaming declarations and the transactional file sink factory."""

from .files import file_sink, filesystem_capabilities
from .sinks import SinkState, TransactionalSink

__all__ = ["SinkState", "TransactionalSink", "file_sink", "filesystem_capabilities"]
