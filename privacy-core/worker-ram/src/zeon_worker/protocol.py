import binascii
import struct
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"ZWN1"
VERSION = 1
MAX_RANK = 4
MAX_DIM = 32768
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_ATTESTATION_PAYLOAD_BYTES = 1024 * 1024
MAX_ELEMENTS = MAX_PAYLOAD_BYTES // 2
MAX_TIMESTEP = 100000

_HEADER = struct.Struct("<4sBBBBHIIIIIIIQI")
HEADER_SIZE = _HEADER.size

_FORBIDDEN_PAYLOAD_PREFIXES = (
    b"\x80\x02",
    b"\x80\x03",
    b"\x80\x04",
    b"\x80\x05",
    b"PK\x03\x04",
)


class ProtocolError(ValueError):
    pass


class MalformedFrame(ProtocolError):
    pass


class Mode(IntEnum):
    A = 1
    B = 2
    C = 3


class DType(IntEnum):
    NONE = 0
    FLOAT16 = 1
    BFLOAT16 = 2
    INT64 = 4


@dataclass(frozen=True)
class FrameHeader:
    mode: Mode
    dtype: DType
    shape: tuple[int, ...]
    t_start: int
    t_end: int
    job_id: int = 0

    @property
    def element_count(self) -> int:
        count = 1
        for dim in self.shape:
            count *= dim
        return count


@dataclass
class Frame:
    header: FrameHeader
    payload: bytearray


def _validate(
    mode_int: int,
    dtype_int: int,
    dims: tuple[int, int, int, int],
    ndim: int,
    payload_len: int,
    t_start: int,
    t_end: int,
    job_id: int,
) -> FrameHeader:
    try:
        mode = Mode(mode_int)
    except ValueError as exc:
        raise MalformedFrame(f"unknown mode code: {mode_int}") from exc
    try:
        dtype = DType(dtype_int)
    except ValueError as exc:
        raise MalformedFrame(f"unknown dtype code: {dtype_int}") from exc
    if ndim < 1 or ndim > MAX_RANK:
        raise MalformedFrame(f"invalid rank: {ndim}")
    if any(dims[ndim:]):
        raise MalformedFrame("nonzero shape entry beyond rank")
    shape = dims[:ndim]
    count = 1
    for dim in shape:
        if dim < 1 or dim > MAX_DIM:
            raise MalformedFrame(f"invalid dimension: {dim}")
        count *= dim
        if count > MAX_ELEMENTS:
            raise MalformedFrame("element count exceeds limit")
    if mode is Mode.C:
        if dtype is not DType.NONE:
            raise MalformedFrame("mode C requires dtype NONE")
        if payload_len < 1 or payload_len > MAX_ATTESTATION_PAYLOAD_BYTES:
            raise MalformedFrame("mode C payload length out of range")
        if shape != (payload_len,):
            raise MalformedFrame("mode C shape must equal payload length")
        if t_start != 0 or t_end != 0:
            raise MalformedFrame("mode C requires zero timestep range")
    else:
        if dtype not in (DType.FLOAT16, DType.BFLOAT16, DType.INT64):
            raise MalformedFrame("modes A/B require float16, bfloat16, or int64")
        if mode is Mode.A and dtype is DType.INT64:
            raise MalformedFrame("mode A does not accept int64")
        if payload_len > MAX_PAYLOAD_BYTES:
            raise MalformedFrame("payload exceeds limit")
        elem = 8 if dtype is DType.INT64 else 2
        if payload_len != count * elem:
            raise MalformedFrame("payload length does not match shape and dtype")
    if t_start > t_end or t_end > MAX_TIMESTEP:
        raise MalformedFrame("invalid timestep range")
    if mode is Mode.B and (t_start != 0 or t_end != 0):
        raise MalformedFrame("mode B requires zero timestep range")
    return FrameHeader(
        mode=mode,
        dtype=dtype,
        shape=tuple(shape),
        t_start=t_start,
        t_end=t_end,
        job_id=job_id,
    )


def _parse_header_prefix(data: bytes | bytearray) -> tuple[FrameHeader, int, int]:
    if len(data) < HEADER_SIZE:
        raise MalformedFrame("frame shorter than header")
    fields = _HEADER.unpack(bytes(data[:HEADER_SIZE]))
    (
        magic,
        version,
        mode_int,
        dtype_int,
        reserved,
        ndim,
        dim0,
        dim1,
        dim2,
        dim3,
        payload_len,
        t_start,
        t_end,
        job_id,
        crc32,
    ) = fields
    if magic != MAGIC:
        raise MalformedFrame("invalid frame magic")
    if version != VERSION:
        raise MalformedFrame(f"unsupported protocol version: {version}")
    if reserved != 0:
        raise MalformedFrame("reserved header byte must be zero")
    header = _validate(
        mode_int,
        dtype_int,
        (dim0, dim1, dim2, dim3),
        ndim,
        payload_len,
        t_start,
        t_end,
        job_id,
    )
    return header, payload_len, crc32


def parse_header(data: bytes | bytearray) -> tuple[FrameHeader, int]:
    header, payload_len, _crc32 = _parse_header_prefix(data)
    return header, payload_len


def parse_frame(data: bytes | bytearray) -> Frame:
    header, payload_len, expected_crc32 = _parse_header_prefix(data)
    expected_len = HEADER_SIZE + payload_len
    if len(data) != expected_len:
        raise MalformedFrame(
            f"frame length {len(data)} does not match header payload length {payload_len}"
        )
    payload = bytearray(data[HEADER_SIZE:])
    try:
        if payload.startswith(_FORBIDDEN_PAYLOAD_PREFIXES):
            raise MalformedFrame("forbidden serialized-object payload encoding")
        actual_crc32 = binascii.crc32(payload) & 0xFFFFFFFF
        if actual_crc32 != expected_crc32:
            raise MalformedFrame("payload CRC32 mismatch")
    except BaseException:
        from .scrubbing import wipe_buffer

        wipe_buffer(payload)
        raise
    return Frame(header=header, payload=payload)


def build_frame(
    *,
    mode: Mode,
    dtype: DType,
    shape: tuple[int, ...],
    payload: bytes | bytearray,
    t_start: int = 0,
    t_end: int = 0,
    job_id: int = 0,
) -> bytes:
    payload_len = len(payload)
    padded = tuple(shape) + (0,) * (MAX_RANK - len(shape))
    header = _validate(
        int(mode),
        int(dtype),
        padded,
        len(shape),
        payload_len,
        t_start,
        t_end,
        job_id,
    )
    if bytes(payload[:2]) in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05") or bytes(
        payload[:4]
    ) == b"PK\x03\x04":
        raise MalformedFrame("forbidden serialized-object payload encoding")
    crc32 = binascii.crc32(payload) & 0xFFFFFFFF
    packed = _HEADER.pack(
        MAGIC,
        VERSION,
        int(header.mode),
        int(header.dtype),
        0,
        len(header.shape),
        *padded,
        payload_len,
        header.t_start,
        header.t_end,
        header.job_id,
        crc32,
    )
    return packed + bytes(payload)
