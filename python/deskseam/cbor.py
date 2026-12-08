"""Pure-Python RFC 8949 Section 4.2 Core Deterministic CBOR Encoder matching js/src/cbor.js byte-for-byte."""

from __future__ import annotations

import math
import struct
from typing import Any


def _encode_uint_arg(major_type: int, n: int) -> bytes:
    mt = major_type << 5
    if n < 24:
        return bytes([mt | n])
    if n <= 0xFF:
        return bytes([mt | 24, n])
    if n <= 0xFFFF:
        return struct.pack(">BH", mt | 25, n)
    if n <= 0xFFFFFFFF:
        return struct.pack(">BI", mt | 26, n)
    return struct.pack(">BQ", mt | 27, n)


def _encode_number(val: float | int) -> bytes:
    if isinstance(val, float):
        if not math.isfinite(val):
            return b"\xf6"
        if val == 0.0:
            return b"\x00"
        if val.is_integer() and abs(val) <= 0x1FFFFFFFFFFFFF:
            ival = int(val)
            return _encode_uint_arg(0, ival) if ival >= 0 else _encode_uint_arg(1, -1 - ival)
        # Shortest lossless float (f16 -> f32 -> f64)
        try:
            b16 = struct.pack(">e", val)
            if struct.unpack(">e", b16)[0] == val:
                return b"\xf9" + b16
        except OverflowError:
            pass
        try:
            b32 = struct.pack(">f", val)
            if struct.unpack(">f", b32)[0] == val:
                return b"\xfa" + b32
        except OverflowError:
            pass
        return b"\xfb" + struct.pack(">d", val)

    if val == 0:
        return b"\x00"
    if val > 0:
        return _encode_uint_arg(0, val)
    return _encode_uint_arg(1, -1 - val)


def encode_canonical_cbor(value: Any) -> bytes:
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, (int, float)):
        return _encode_number(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _encode_uint_arg(3, len(raw)) + raw
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _encode_uint_arg(2, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _encode_uint_arg(4, len(value)) + b"".join(encode_canonical_cbor(v) for v in value)
    if isinstance(value, dict):
        pairs = [(encode_canonical_cbor(str(k)), encode_canonical_cbor(v)) for k, v in value.items()]
        pairs.sort(key=lambda item: item[0])
        return _encode_uint_arg(5, len(pairs)) + b"".join(kb + vb for kb, vb in pairs)
    return encode_canonical_cbor(str(value))


def canonical_cbor_hex(value: Any) -> str:
    return encode_canonical_cbor(value).hex()
