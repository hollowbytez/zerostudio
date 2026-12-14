import io

import numpy as np
import pytest

from zeon_client.errors import FramingError
from zeon_client.tensor_framing import bf16_uint16_to_float, decode_tensor, encode_tensor, float_to_bf16_uint16, read_frame, write_frame
from zeon_client.zeonp import FLAG_SHARE, ztensor_build, ztensor_parse


def test_f16_roundtrip_exact_and_header():
    tensor = np.array([[0.0, 1.5, -2.25]], dtype=np.float32)
    blob = encode_tensor(tensor, dtype="f16")
    assert blob[:4] == b"ZTEN"
    info = ztensor_parse(blob)
    assert info["dtype"] == "F16" and info["shape"] == (1, 3) and info["flags"] == 1
    decoded = decode_tensor(blob)
    assert decoded.dtype == "f16"
    np.testing.assert_array_equal(decoded.tensor, tensor.astype("<f2"))


def test_f32_and_i64_roundtrip():
    f32 = np.arange(6, dtype="<f4").reshape(2, 3)
    np.testing.assert_array_equal(decode_tensor(encode_tensor(f32, dtype="f32")).tensor, f32)
    i64 = np.array([[0, (1 << 64) - 60]], dtype="<u8")
    decoded = decode_tensor(encode_tensor(i64, dtype="i64", flags=1 | 2))
    assert decoded.dtype == "i64" and decoded.flags == 1 | FLAG_SHARE
    np.testing.assert_array_equal(decoded.tensor, i64)


def test_bf16_known_values():
    values = np.array([1.0, -2.5, 0.5, 3.0], dtype=np.float32)
    bits = float_to_bf16_uint16(values).astype(np.uint32)
    assert bits.tolist() == [0x3F80, 0xC020, 0x3F00, 0x4040]
    decoded = decode_tensor(encode_tensor(values, dtype="bf16"))
    assert decoded.dtype == "bf16"
    np.testing.assert_array_equal(decoded.tensor, values)
    assert np.allclose(bf16_uint16_to_float(float_to_bf16_uint16(np.array([1.1], dtype=np.float32))), [1.1], rtol=0.01)


def test_raw_payload_bytes_are_tensor_bytes():
    tensor = np.ones((2, 3), dtype="<f2")
    blob = encode_tensor(tensor, dtype="f16")
    assert blob[96:] == tensor.tobytes()
    assert len(blob) == 96 + 12


def test_rejects_bad_magic_crc_and_trailing():
    blob = bytearray(encode_tensor(np.ones((2,), dtype="<f2"), dtype="f16"))
    bad_magic = bytearray(blob)
    bad_magic[0] = ord("X")
    with pytest.raises(FramingError):
        decode_tensor(bytes(bad_magic))
    bad_crc = bytearray(blob)
    bad_crc[10] ^= 0xFF
    with pytest.raises(FramingError):
        decode_tensor(bytes(bad_crc))
    with pytest.raises(FramingError):
        decode_tensor(bytes(blob) + b"x")
    with pytest.raises(FramingError):
        decode_tensor(bytes(blob)[:-1])


def test_rejects_data_tamper_via_sha256():
    blob = bytearray(encode_tensor(np.ones((4,), dtype="<f2"), dtype="f16"))
    blob[-1] ^= 0xFF
    with pytest.raises(FramingError):
        decode_tensor(bytes(blob))


def test_rejects_invalid_dtype_and_rank():
    with pytest.raises(FramingError):
        ztensor_build("BOOL", (2,), b"\x01\x00")
    with pytest.raises(FramingError):
        encode_tensor(np.ones((2, 2, 2, 2, 2), dtype="<f2"), dtype="f16")
    with pytest.raises(FramingError):
        encode_tensor(np.ones((2,), dtype="<f2"), dtype="f64")


def test_stream_roundtrip():
    stream = io.BytesIO()
    write_frame(stream, encode_tensor(np.arange(6, dtype="<f2").reshape(2, 3), dtype="f16"))
    write_frame(stream, encode_tensor(np.ones((1,), dtype="<f2"), dtype="f16"))
    stream.seek(0)
    assert decode_tensor(read_frame(stream)).shape == (2, 3)
    assert decode_tensor(read_frame(stream)).shape == (1,)
