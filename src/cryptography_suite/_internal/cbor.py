"""Strict deterministic CBOR subset for envelope headers.

Only the RFC 8949 section 4.2.1 "core deterministic encoding" of a small
subset is accepted:

* major type 0 (unsigned integer), 2 (byte string), 3 (UTF-8 text string),
  4 (array), and 5 (map);
* definite lengths only, each argument in its shortest form;
* map keys that are unsigned integers or text strings, strictly increasing in
  the bytewise order of their encodings (so no duplicates);
* bounded nesting depth, item count, and input size.

Negative integers, tags, floating point, simple values (including booleans
and null), indefinite lengths, and reserved additional-information values are
rejected. Decoding never allocates more than the input it was given.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final, TypeAlias

CBORKey: TypeAlias = int | str
CBORValue: TypeAlias = (
    int | bytes | str | list["CBORValue"] | dict["CBORKey", "CBORValue"]
)

_MAJOR_UNSIGNED: Final = 0
_MAJOR_BYTES: Final = 2
_MAJOR_TEXT: Final = 3
_MAJOR_ARRAY: Final = 4
_MAJOR_MAP: Final = 5
_MAX_UINT: Final = (1 << 64) - 1


class CBORError(ValueError):
    """Input is not in the accepted deterministic CBOR subset."""


def _head(major: int, argument: int) -> bytes:
    if argument < 0 or argument > _MAX_UINT:
        raise CBORError("integer outside the unsigned 64-bit range")
    prefix = major << 5
    if argument < 24:
        return bytes((prefix | argument,))
    if argument <= 0xFF:
        return bytes((prefix | 24,)) + argument.to_bytes(1, "big")
    if argument <= 0xFFFF:
        return bytes((prefix | 25,)) + argument.to_bytes(2, "big")
    if argument <= 0xFFFFFFFF:
        return bytes((prefix | 26,)) + argument.to_bytes(4, "big")
    return bytes((prefix | 27,)) + argument.to_bytes(8, "big")


def encode(value: object) -> bytes:
    """Encode ``value`` deterministically or raise :class:`CBORError`."""
    parts: list[bytes] = []
    _encode_into(value, parts, depth=0)
    return b"".join(parts)


def _encode_into(value: object, parts: list[bytes], *, depth: int) -> None:
    if depth > 16:
        raise CBORError("encoding nesting is too deep")
    if type(value) is int:
        parts.append(_head(_MAJOR_UNSIGNED, value))
    elif isinstance(value, bytes | bytearray | memoryview):
        data = bytes(value)
        parts.append(_head(_MAJOR_BYTES, len(data)))
        parts.append(data)
    elif type(value) is str:
        data = value.encode("utf-8", "strict")
        parts.append(_head(_MAJOR_TEXT, len(data)))
        parts.append(data)
    elif isinstance(value, Sequence):
        parts.append(_head(_MAJOR_ARRAY, len(value)))
        for item in value:
            _encode_into(item, parts, depth=depth + 1)
    elif isinstance(value, Mapping):
        encoded_items: list[tuple[bytes, object]] = []
        for key, item in value.items():
            if type(key) is not int and type(key) is not str:
                raise CBORError("map keys must be unsigned integers or text")
            encoded_items.append((encode(key), item))
        encoded_items.sort(key=lambda pair: pair[0])
        for (left, _), (right, _) in zip(
            encoded_items, encoded_items[1:], strict=False
        ):
            if left == right:
                raise CBORError("duplicate map key")
        parts.append(_head(_MAJOR_MAP, len(encoded_items)))
        for encoded_key, item in encoded_items:
            parts.append(encoded_key)
            _encode_into(item, parts, depth=depth + 1)
    else:
        raise CBORError("value type is outside the deterministic subset")


class _Decoder:
    __slots__ = ("_data", "_items", "_max_depth", "_max_items", "_offset")

    def __init__(self, data: bytes, *, max_depth: int, max_items: int) -> None:
        self._data = data
        self._offset = 0
        self._items = 0
        self._max_depth = max_depth
        self._max_items = max_items

    def finish(self) -> None:
        if self._offset != len(self._data):
            raise CBORError("trailing bytes after the CBOR item")

    def _take(self, count: int) -> bytes:
        end = self._offset + count
        if count < 0 or end > len(self._data):
            raise CBORError("truncated CBOR item")
        chunk = self._data[self._offset : end]
        self._offset = end
        return chunk

    def _argument(self) -> tuple[int, int]:
        initial = self._take(1)[0]
        major = initial >> 5
        info = initial & 0x1F
        if info < 24:
            return major, info
        if info == 24:
            value = self._take(1)[0]
            if value < 24:
                raise CBORError("non-shortest integer encoding")
            return major, value
        if info == 25:
            value = int.from_bytes(self._take(2), "big")
            if value <= 0xFF:
                raise CBORError("non-shortest integer encoding")
            return major, value
        if info == 26:
            value = int.from_bytes(self._take(4), "big")
            if value <= 0xFFFF:
                raise CBORError("non-shortest integer encoding")
            return major, value
        if info == 27:
            value = int.from_bytes(self._take(8), "big")
            if value <= 0xFFFFFFFF:
                raise CBORError("non-shortest integer encoding")
            return major, value
        raise CBORError("indefinite or reserved CBOR length")

    def item(self, depth: int) -> tuple[CBORValue, int, int]:
        """Return the decoded item and the slice it occupied."""
        if depth > self._max_depth:
            raise CBORError("CBOR nesting exceeds the limit")
        self._items += 1
        if self._items > self._max_items:
            raise CBORError("CBOR item count exceeds the limit")
        start = self._offset
        major, argument = self._argument()
        value: CBORValue
        if major == _MAJOR_UNSIGNED:
            value = argument
        elif major == _MAJOR_BYTES:
            value = self._take(argument)
        elif major == _MAJOR_TEXT:
            raw = self._take(argument)
            try:
                value = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                raise CBORError("text string is not valid UTF-8") from None
        elif major == _MAJOR_ARRAY:
            # Each element needs at least one byte, so a bound check before
            # the loop prevents allocating on a forged length.
            if argument > len(self._data) - self._offset:
                raise CBORError("array length exceeds the remaining input")
            value = [self.item(depth + 1)[0] for _ in range(argument)]
        elif major == _MAJOR_MAP:
            if argument > (len(self._data) - self._offset) // 2:
                raise CBORError("map length exceeds the remaining input")
            mapping: dict[CBORKey, CBORValue] = {}
            previous_key: bytes | None = None
            for _ in range(argument):
                key, key_start, key_end = self.item(depth + 1)
                if type(key) is not int and type(key) is not str:
                    raise CBORError("map keys must be unsigned integers or text")
                encoded_key = self._data[key_start:key_end]
                if previous_key is not None and encoded_key <= previous_key:
                    raise CBORError("map keys are unsorted or duplicated")
                previous_key = encoded_key
                mapping[key] = self.item(depth + 1)[0]
            value = mapping
        else:
            raise CBORError("CBOR major type is outside the accepted subset")
        return value, start, self._offset


def decode(data: bytes, *, max_depth: int = 8, max_items: int = 4096) -> CBORValue:
    """Decode exactly one deterministic item that spans all of ``data``."""
    decoder = _Decoder(bytes(data), max_depth=max_depth, max_items=max_items)
    value = decoder.item(0)[0]
    decoder.finish()
    return value


__all__: list[str] = []
