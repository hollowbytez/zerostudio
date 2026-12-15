from __future__ import annotations

import struct
from dataclasses import dataclass

import numpy as np

from .errors import FramingError
from .zeonp import FLAG_CONTINUOUS, MAX_TENSOR_BYTES_WORKER, ztensor_build, ztensor_parse

MAX_PAYLOAD = MAX_TENSOR_BYTES_WORKER
_DTYPE_BY_NAME = {"f16": "F16", "bf16": "BF16", "f32": "F32", "i64": "I64", "i32": "I32", "u8": "U8"}
_NUMPY_BY_NAME = {"F16": "<f2", "F32": "<f4", "I64": "<u8", "I32": "<i4", "U8": "<u1"}


@dataclass(frozen=True)
class DecodedTensor:
    tensor: np.ndarray
    dtype: str
    shape: tuple[int, ...]
    flags: int
    sha256: bytes


def float_to_bf16_uint16(values: object) -> np.ndarray:
    bits = np.ascontiguousarray(values, dtype=np.float32).view(np.uint32)
    rounded = bits + np.uint32(0x7FFF) + ((bits >> np.uint32(16)) & np.uint32(1))
    return (rounded >> np.uint32(16)).astype("<u2")


def bf16_uint16_to_float(values: np.ndarray) -> np.ndarray:
    bits = (np.asarray(values, dtype=np.uint32) << np.uint32(16)).astype(np.uint32)
    return bits.view(np.float32)


def tensor_to_wire_bytes(tensor: np.ndarray, dtype: str) -> bytes:
    name = dtype.lower()
    if name not in _DTYPE_BY_NAME:
        raise FramingError(f"unsupported wire dtype {dtype!r}")
    if name == "bf16":
        return float_to_bf16_uint16(tensor).tobytes(order="C")
    if name == "i64":
        return np.ascontiguousarray(tensor, dtype="<u8").tobytes(order="C")
    if name == "f16":
        return np.ascontiguousarray(tensor, dtype="<f2").tobytes(order="C")
    if name == "f32":
        return np.ascontiguousarray(tensor, dtype="<f4").tobytes(order="C")
    if name == "i32":
        return np.ascontiguousarray(tensor, dtype="<i4").tobytes(order="C")
    return np.ascontiguousarray(tensor, dtype="<u1").tobytes(order="C")


def wire_bytes_to_tensor(payload: bytes, dtype: str, shape: tuple[int, ...]) -> np.ndarray:
    name = dtype.lower()
    if name == "bf16":
        return bf16_uint16_to_float(np.frombuffer(payload, dtype="<u2")).reshape(shape).copy()
    wire_name = _DTYPE_BY_NAME[name]
    return np.frombuffer(payload, dtype=np.dtype(_NUMPY_BY_NAME[wire_name])).reshape(shape).copy()


def encode_tensor(tensor: np.ndarray, dtype: str = "f16", flags: int = FLAG_CONTINUOUS) -> bytes:
    array = np.asarray(tensor)
    if array.ndim == 0 or array.ndim > 4:
        raise FramingError(f"tensor rank {array.ndim} not allowed in ZTENSOR1 wire tensors")
    payload = tensor_to_wire_bytes(array, dtype)
    if len(payload) > MAX_TENSOR_BYTES_WORKER:
        raise FramingError("tensor exceeds maximum size")
    return ztensor_build(_DTYPE_BY_NAME[dtype.lower()], tuple(int(dim) for dim in array.shape), payload, flags)


def decode_tensor(blob: bytes) -> DecodedTensor:
    info = ztensor_parse(blob)
    name = info["dtype"].lower()
    return DecodedTensor(tensor=wire_bytes_to_tensor(info["data"], name, info["shape"]), dtype=name, shape=info["shape"], flags=info["flags"], sha256=info["sha256"])


def read_exact(stream: object, size: int) -> bytes:
    reader = getattr(stream, "read", None) or getattr(stream, "recv")
    chunks = bytearray()
    while len(chunks) < size:
        piece = reader(size - len(chunks))
        if not piece:
            raise FramingError("stream ended mid-frame")
        chunks.extend(piece)
    return bytes(chunks)


def write_frame(stream: object, frame: bytes) -> None:
    writer = getattr(stream, "sendall", None)
    if callable(writer):
        writer(struct.pack("<Q", len(frame)) + frame)
        return
    stream.write(struct.pack("<Q", len(frame)))
    stream.write(frame)
    flush = getattr(stream, "flush", None)
    if callable(flush):
        flush()


def read_frame(stream: object) -> bytes:
    header = read_exact(stream, 8)
    (size,) = struct.unpack("<Q", header)
    if size > MAX_TENSOR_BYTES_WORKER + 4096:
        raise FramingError("stream frame exceeds maximum wire size")
    return read_exact(stream, size)
