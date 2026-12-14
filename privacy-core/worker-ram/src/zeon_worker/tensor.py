import struct
from array import array
from collections.abc import Sequence

from .protocol import DType

_CHUNK = 8192
_FLOAT16_MAX = 65504.0


def decode_floats(raw: bytes | bytearray, dtype: DType) -> array:
    if dtype not in (DType.FLOAT16, DType.BFLOAT16):
        raise ValueError("only float16/bfloat16 payloads can be decoded as tensors")
    if len(raw) % 2:
        raise ValueError("raw tensor buffer length must be even")
    count = len(raw) // 2
    if count == 0:
        return array("f")
    if dtype is DType.FLOAT16:
        return array("f", struct.unpack(f"<{count}e", bytes(raw)))
    bits = struct.unpack(f"<{count}H", bytes(raw))
    values = array("f", bytes(4 * count))
    for index, value_bits in enumerate(bits):
        values[index] = struct.unpack("<f", struct.pack("<I", value_bits << 16))[0]
    return values


def _clamp_float16(value: float) -> float:
    if value > _FLOAT16_MAX:
        return _FLOAT16_MAX
    if value < -_FLOAT16_MAX:
        return -_FLOAT16_MAX
    return value


def encode_floats(values: Sequence[float], dtype: DType) -> bytearray:
    if dtype not in (DType.FLOAT16, DType.BFLOAT16):
        raise ValueError("only float16/bfloat16 payloads can be encoded as tensors")
    out = bytearray(2 * len(values))
    if dtype is DType.FLOAT16:
        for start in range(0, len(values), _CHUNK):
            chunk = values[start : start + _CHUNK]
            packed = struct.pack(
                f"<{len(chunk)}e", *(_clamp_float16(float(v)) for v in chunk)
            )
            out[start * 2 : start * 2 + len(packed)] = packed
        return out
    for index, value in enumerate(values):
        bits = struct.unpack("<I", struct.pack("<f", float(value)))[0]
        struct.pack_into("<H", out, index * 2, (bits >> 16) & 0xFFFF)
    return out
