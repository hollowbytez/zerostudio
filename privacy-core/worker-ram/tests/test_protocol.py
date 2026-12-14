import binascii
import struct

import pytest

from zeon_worker.protocol import (
    HEADER_SIZE,
    MAGIC,
    MAX_PAYLOAD_BYTES,
    DType,
    MalformedFrame,
    Mode,
    build_frame,
    parse_frame,
    parse_header,
)
from zeon_worker.tensor import decode_floats, encode_floats


def _f16(values):
    return encode_floats(list(values), DType.FLOAT16)


def _bf16(values):
    return encode_floats(list(values), DType.BFLOAT16)


def test_roundtrip_float16():
    payload = _f16([1.0, -2.5, 0.25])
    frame = build_frame(
        mode=Mode.A, dtype=DType.FLOAT16, shape=(3,), payload=payload,
        t_start=2, t_end=9, job_id=42,
    )
    parsed = parse_frame(frame)
    assert parsed.header.mode is Mode.A
    assert parsed.header.dtype is DType.FLOAT16
    assert parsed.header.shape == (3,)
    assert (parsed.header.t_start, parsed.header.t_end) == (2, 9)
    assert parsed.header.job_id == 42
    assert decode_floats(parsed.payload, DType.FLOAT16) == pytest.approx(
        [1.0, -2.5, 0.25], abs=1e-3
    )


def test_roundtrip_bfloat16_multidim():
    payload = _bf16([1.0, 2.0, 3.0, 4.0])
    frame = build_frame(
        mode=Mode.B, dtype=DType.BFLOAT16, shape=(2, 2), payload=payload
    )
    parsed = parse_frame(frame)
    assert parsed.header.shape == (2, 2)
    assert parsed.header.element_count == 4
    assert decode_floats(parsed.payload, DType.BFLOAT16) == pytest.approx(
        [1.0, 2.0, 3.0, 4.0], abs=1e-2
    )


def test_header_layout_size():
    assert HEADER_SIZE == 50


def test_rejects_bad_magic():
    frame = bytearray(build_frame(
        mode=Mode.A, dtype=DType.FLOAT16, shape=(1,), payload=_f16([1.0])
    ))
    frame[0:4] = b"XXXX"
    with pytest.raises(MalformedFrame):
        parse_frame(bytes(frame))


def test_rejects_truncated_and_extra_bytes():
    frame = build_frame(
        mode=Mode.A, dtype=DType.FLOAT16, shape=(2,), payload=_f16([1.0, 2.0])
    )
    with pytest.raises(MalformedFrame):
        parse_frame(frame[:-1])
    with pytest.raises(MalformedFrame):
        parse_frame(frame + b"\x00")
    with pytest.raises(MalformedFrame):
        parse_frame(frame[:10])


def test_rejects_crc_mismatch():
    frame = bytearray(build_frame(
        mode=Mode.A, dtype=DType.FLOAT16, shape=(2,), payload=_f16([1.0, 2.0])
    ))
    frame[-1] ^= 0xFF
    with pytest.raises(MalformedFrame):
        parse_frame(bytes(frame))


def test_rejects_forbidden_serialization_prefixes():
    for prefix in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05", b"PK\x03\x04"):
        payload = bytearray(prefix + b"\x00" * (8 - len(prefix)))
        with pytest.raises(MalformedFrame):
            build_frame(
                mode=Mode.A, dtype=DType.FLOAT16, shape=(4,), payload=payload
            )


def test_rejects_forbidden_prefix_with_valid_crc():
    payload = b"\x80\x04" + b"\x00\x00" * 3
    crc = binascii.crc32(payload) & 0xFFFFFFFF
    header = struct.pack(
        "<4sBBBBHIIIIIIIQI",
        MAGIC, 1, 1, 1, 0, 1, 4, 0, 0, 0, len(payload), 0, 1, 7, crc,
    )
    with pytest.raises(MalformedFrame):
        parse_frame(header + payload)


def test_rejects_oversized_claimed_payload_before_body():
    payload_len = MAX_PAYLOAD_BYTES + 2
    header = struct.pack(
        "<4sBBBBHIIIIIIIQI",
        MAGIC, 1, 1, 1, 0, 1, 4, 0, 0, 0, payload_len, 0, 1, 7, 0,
    )
    with pytest.raises(MalformedFrame):
        parse_header(header)
    with pytest.raises(MalformedFrame):
        parse_frame(header)


def test_rejects_wrong_dtype_and_mode_codes():
    for mode_int, dtype_int in ((9, 1), (1, 9), (1, 0), (2, 0), (3, 1)):
        header = struct.pack(
            "<4sBBBBHIIIIIIIQI",
            MAGIC, 1, mode_int, dtype_int, 0, 1, 1, 0, 0, 0, 2, 0, 0, 1, 0,
        )
        with pytest.raises(MalformedFrame):
            parse_header(header)


def test_rejects_bad_rank_and_dimensions():
    cases = [
        (0, (1, 0, 0, 0)),
        (5, (1, 1, 1, 1)),
        (1, (0, 0, 0, 0)),
        (2, (2, 0, 0, 0)),
        (1, (2, 3, 0, 0)),
        (1, (40000, 0, 0, 0)),
    ]
    for ndim, dims in cases:
        header = struct.pack(
            "<4sBBBBHIIIIIIIQI",
            MAGIC, 1, 1, 1, 0, ndim, *dims, 2, 0, 1, 1, 0,
        )
        with pytest.raises(MalformedFrame):
            parse_header(header)


def test_rejects_shape_payload_mismatch():
    with pytest.raises(MalformedFrame):
        build_frame(
            mode=Mode.A, dtype=DType.FLOAT16, shape=(4,),
            payload=_f16([1.0, 2.0]),
        )
    header = struct.pack(
        "<4sBBBBHIIIIIIIQI",
        MAGIC, 1, 1, 1, 0, 1, 4, 0, 0, 0, 3, 0, 1, 1, 0,
    )
    with pytest.raises(MalformedFrame):
        parse_header(header)


def test_rejects_bad_timestep_ranges():
    with pytest.raises(MalformedFrame):
        build_frame(
            mode=Mode.A, dtype=DType.FLOAT16, shape=(1,),
            payload=_f16([1.0]), t_start=5, t_end=4,
        )
    with pytest.raises(MalformedFrame):
        build_frame(
            mode=Mode.B, dtype=DType.FLOAT16, shape=(1,),
            payload=_f16([1.0]), t_start=1, t_end=1,
        )
    with pytest.raises(MalformedFrame):
        build_frame(
            mode=Mode.C, dtype=DType.NONE, shape=(4,),
            payload=b"abcd", t_start=0, t_end=1,
        )


def test_rejects_reserved_byte_and_bad_version():
    payload = _f16([1.0])
    for version, reserved in ((2, 0), (1, 1)):
        header = struct.pack(
            "<4sBBBBHIIIIIIIQI",
            MAGIC, version, 1, 1, reserved, 1, 1, 0, 0, 0,
            len(payload), 0, 1, 1, binascii.crc32(payload) & 0xFFFFFFFF,
        )
        with pytest.raises(MalformedFrame):
            parse_frame(header + bytes(payload))


def test_mode_c_frame_roundtrip():
    nonce = bytes(range(32))
    frame = build_frame(mode=Mode.C, dtype=DType.NONE, shape=(32,), payload=nonce)
    parsed = parse_frame(frame)
    assert parsed.header.mode is Mode.C
    assert bytes(parsed.payload) == nonce
