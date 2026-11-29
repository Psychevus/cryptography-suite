"""Bounded CBOR (RFC 8949) for COSE messages and keys.

COSE needs more of CBOR than the envelope format: negative integers (header
labels such as ``ek`` and COSE_Key parameters), tags (COSE_Encrypt0 is tag
16, COSE_Encrypt tag 96), and, in header values written by other
implementations, booleans, null, and floating point. This codec is kept
apart from the envelope's strict deterministic subset so neither loosens the
other.

Decoding accepts any well-formed item with definite lengths, in any key order
and argument width, because COSE does not require deterministic encoding of
messages and integrity rests on the original protected-header bytes, never
on re-encoding. It rejects indefinite lengths, reserved and unassigned simple
values, duplicate map keys (RFC 9052 section 9), map keys other than
integers, text, or byte strings, invalid UTF-8, trailing bytes, and input
beyond the nesting and item bounds.

Encoding is the core deterministic encoding of RFC 8949 section 4.2.1:
shortest arguments, definite lengths, and map keys sorted by the bytewise
order of their encodings.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, TypeAlias

from ..errors import EnvelopeError, ErrorCode

_SIMPLE_VALUES: Final = {20: False, 21: True, 22: None}


@dataclass(frozen=True, slots=True)
class Tag:
    """A tagged CBOR item."""

    number: int
    value: object


@dataclass(frozen=True, slots=True)
class Undefined:
    """The CBOR ``undefined`` simple value."""


Key: TypeAlias = int | str | bytes


def _head(major: int, argument: int) -> bytes:
    if argument < 24:
        return bytes((major << 5 | argument,))
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << (8 * width):
            return bytes((major << 5 | info,)) + argument.to_bytes(width, "big")
    raise ValueError("integer is outside the CBOR range")


def encode(value: object) -> bytes:
    """Encode ``value`` deterministically.

    Supported values are ``int`` (within the 65-bit CBOR range), ``bytes``,
    ``str``, sequences, mappings with integer, text, or byte-string keys, and
    :class:`Tag`.
    """
    parts: list[bytes] = []
    _encode_into(value, parts, 0)
    return b"".join(parts)


def _encode_into(value: object, parts: list[bytes], depth: int) -> None:
    if depth > 16:
        raise ValueError("CBOR nesting is too deep")
    if type(value) is int:
        if value >= 0:
            parts.append(_head(0, value))
        else:
            parts.append(_head(1, -1 - value))
    elif isinstance(value, bytes | bytearray | memoryview):
        data = bytes(value)
        parts.append(_head(2, len(data)))
        parts.append(data)
    elif type(value) is str:
        data = value.encode("utf-8")
        parts.append(_head(3, len(data)))
        parts.append(data)
    elif isinstance(value, Tag):
        parts.append(_head(6, value.number))
        _encode_into(value.value, parts, depth + 1)
    elif isinstance(value, Mapping):
        items = []
        for key, item in value.items():
            if type(key) not in (int, str, bytes):
                raise ValueError("CBOR map keys must be integers, text, or bytes")
            items.append((encode(key), item))
        items.sort(key=lambda pair: pair[0])
        parts.append(_head(5, len(items)))
        for encoded_key, item in items:
            parts.append(encoded_key)
            _encode_into(item, parts, depth + 1)
    elif isinstance(value, Sequence) and not isinstance(value, str):
        parts.append(_head(4, len(value)))
        for item in value:
            _encode_into(item, parts, depth + 1)
    else:
        raise ValueError("value cannot be encoded as COSE CBOR")


def _invalid() -> EnvelopeError:
    return EnvelopeError(ErrorCode.FORMAT_INVALID)


class _Decoder:
    __slots__ = ("_data", "_items", "_max_depth", "_max_items", "_offset")

    def __init__(self, data: bytes, *, max_depth: int, max_items: int) -> None:
        self._data = data
        self._offset = 0
        self._items = 0
        self._max_depth = max_depth
        self._max_items = max_items

    def _take(self, count: int) -> bytes:
        end = self._offset + count
        if end > len(self._data):
            raise _invalid()
        chunk = self._data[self._offset : end]
        self._offset = end
        return chunk

    def _length(self, argument: int) -> int:
        # Every element needs at least one byte, so a length beyond the
        # remaining input is rejected before anything is allocated for it.
        if argument > len(self._data) - self._offset:
            raise _invalid()
        return argument

    def item(self, depth: int) -> object:
        if depth > self._max_depth:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        self._items += 1
        if self._items > self._max_items:
            raise EnvelopeError(ErrorCode.LIMIT_EXCEEDED)
        initial = self._take(1)[0]
        major, info = initial >> 5, initial & 0x1F
        if major == 7:
            return self._simple(info)
        if info < 24:
            argument = info
        elif info <= 27:
            argument = int.from_bytes(self._take(1 << (info - 24)), "big")
        else:
            # 28 to 30 are reserved; 31 is an indefinite length.
            raise _invalid()
        if major == 0:
            return argument
        if major == 1:
            return -1 - argument
        if major == 2:
            return self._take(self._length(argument))
        if major == 3:
            try:
                return self._take(self._length(argument)).decode("utf-8")
            except UnicodeDecodeError:
                raise _invalid() from None
        if major == 4:
            return [self.item(depth + 1) for _ in range(self._length(argument))]
        if major == 5:
            return self._map(self._length(argument), depth)
        return Tag(argument, self.item(depth + 1))

    def _map(self, count: int, depth: int) -> dict[Key, object]:
        mapping: dict[Key, object] = {}
        for _ in range(count):
            key = self.item(depth + 1)
            if (
                isinstance(key, bool)
                or not isinstance(key, int | str | bytes)
                or key in mapping
            ):
                raise _invalid()
            mapping[key] = self.item(depth + 1)
        return mapping

    def _simple(self, info: int) -> object:
        if info in _SIMPLE_VALUES:
            return _SIMPLE_VALUES[info]
        if info == 23:
            return Undefined()
        if info == 25:
            return float(struct.unpack(">e", self._take(2))[0])
        if info == 26:
            return float(struct.unpack(">f", self._take(4))[0])
        if info == 27:
            return float(struct.unpack(">d", self._take(8))[0])
        # Unassigned simple values, the one-byte simple form, reserved
        # values, and the "break" stop code.
        raise _invalid()

    def finish(self) -> None:
        if self._offset != len(self._data):
            raise EnvelopeError(ErrorCode.TRAILING_DATA)


def decode(data: bytes, *, max_depth: int = 16, max_items: int = 65_536) -> object:
    """Decode exactly one CBOR item spanning all of ``data``."""
    decoder = _Decoder(data, max_depth=max_depth, max_items=max_items)
    value = decoder.item(0)
    decoder.finish()
    return value


__all__ = ["Key", "Tag", "Undefined", "decode", "encode"]
