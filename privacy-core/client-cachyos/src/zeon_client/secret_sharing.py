from __future__ import annotations

import json
import secrets
import struct

import numpy as np

from .errors import ZeonError
from .zeonp import FIELD_P

DEFAULT_FRAC_BITS = 16
RING_MOD = 1 << 64
MODEB3_BUNDLE_MAGIC = b"ZB3S"
MODEB3_RESPONSE_MAGIC = b"ZB3R"


def split_additive_field(values: np.ndarray, prime: int = FIELD_P) -> tuple[np.ndarray, np.ndarray]:
    array = np.asarray(values, dtype=object)
    if array.size == 0:
        raise ZeonError("cannot split an empty tensor")
    if np.any(array < 0) or np.any(array >= prime):
        raise ZeonError("field elements must be in [0, p)")
    shares = []
    for value in array.ravel().tolist():
        share0 = secrets.randbelow(prime)
        shares.append((share0, (int(value) - share0) % prime))
    shape = np.asarray(values).shape
    share0_arr = np.array([pair[0] for pair in shares], dtype=object).reshape(shape).astype("<u8")
    share1_arr = np.array([pair[1] for pair in shares], dtype=object).reshape(shape).astype("<u8")
    return share0_arr, share1_arr


def combine_additive_field(share0: np.ndarray, share1: np.ndarray, prime: int = FIELD_P) -> np.ndarray:
    left = np.asarray(share0, dtype=object)
    right = np.asarray(share1, dtype=object)
    if left.shape != right.shape:
        raise ZeonError("share shapes differ")
    combined = (left + right) % prime
    return np.array(combined.ravel().tolist(), dtype=object).reshape(left.shape).astype("<u8")


def float_to_field(tensor: np.ndarray, frac_bits: int = DEFAULT_FRAC_BITS, prime: int = FIELD_P) -> np.ndarray:
    scaled_float = np.rint(np.asarray(tensor, dtype=np.float64) * float(1 << frac_bits))
    if scaled_float.size and np.max(np.abs(scaled_float)) >= float(1 << 40):
        raise ZeonError("value outside the fixed-point range supported by float_to_field")
    scaled = scaled_float.astype(np.int64).astype(object)
    encoded = np.mod(scaled, prime)
    return np.array(encoded.ravel().tolist(), dtype=object).reshape(np.asarray(tensor).shape).astype("<u8")


def field_to_float(values: np.ndarray, frac_bits: int = DEFAULT_FRAC_BITS, prime: int = FIELD_P) -> np.ndarray:
    array = np.asarray(values, dtype=object)
    centered = np.where(array > prime // 2, array - prime, array)
    return (centered.astype(np.float64) / float(1 << frac_bits)).astype("<f2")


def _to_ring_object(values: np.ndarray) -> np.ndarray:
    return np.mod(np.asarray(values, dtype=object), RING_MOD)


def split_ring(values: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    array = _to_ring_object(values)
    if array.size == 0:
        raise ZeonError("cannot split an empty tensor")
    flat = array.ravel().tolist()
    share0 = [secrets.randbits(64) for _ in flat]
    share1 = [(int(v) - s) % RING_MOD for v, s in zip(flat, share0)]
    shape = array.shape
    return (
        np.array(share0, dtype=object).reshape(shape).astype("<u8"),
        np.array(share1, dtype=object).reshape(shape).astype("<u8"),
    )


def combine_ring(share0: np.ndarray, share1: np.ndarray) -> np.ndarray:
    left = np.asarray(share0, dtype=object)
    right = np.asarray(share1, dtype=object)
    if left.shape != right.shape:
        raise ZeonError("share shapes differ")
    combined = np.mod(left + right, RING_MOD)
    return np.array(combined.ravel().tolist(), dtype=object).reshape(left.shape).astype("<u8")


def float_to_ring(tensor: np.ndarray, frac_bits: int = DEFAULT_FRAC_BITS) -> np.ndarray:
    scaled_float = np.rint(np.asarray(tensor, dtype=np.float64) * float(1 << frac_bits))
    if scaled_float.size and np.max(np.abs(scaled_float)) >= float(1 << 40):
        raise ZeonError("value outside the fixed-point range supported by float_to_ring")
    scaled = scaled_float.astype(np.int64).astype(object)
    encoded = np.mod(scaled, RING_MOD)
    return np.array(encoded.ravel().tolist(), dtype=object).reshape(np.asarray(tensor).shape).astype("<u8")


def ring_to_float(values: np.ndarray, frac_bits: int = DEFAULT_FRAC_BITS) -> np.ndarray:
    array = _to_ring_object(values)
    centered = np.where(array >= (1 << 63), array - RING_MOD, array)
    scaled = np.array([float(v) / float(1 << frac_bits) for v in centered.ravel().tolist()], dtype=np.float64)
    with np.errstate(over="ignore", invalid="ignore"):
        return scaled.reshape(array.shape).astype("<f2")


def ring_split_value(value: int) -> tuple[int, int]:
    share0 = secrets.randbits(64)
    return share0, (int(value) - share0) % RING_MOD


def generate_alpha(module: object | None = None) -> tuple[int, object | None]:
    if module is not None and hasattr(module, "spdz_alpha_generate"):
        handle = module.spdz_alpha_generate()
        return int.from_bytes(handle.as_bytes(), "little"), handle
    return secrets.randbits(64) | 1, None


def verify_spdz(alpha: int, alpha_handle: object | None, module: object | None, z0: np.ndarray, z1: np.ndarray, g0: np.ndarray, g1: np.ndarray) -> bool:
    arrays = [np.asarray(a, dtype="<u8") for a in (z0, z1, g0, g1)]
    if any(a.size == 0 for a in arrays) or len({a.size for a in arrays}) != 1:
        return False
    if module is not None and alpha_handle is not None and hasattr(module, "spdz_verify"):
        return bool(module.spdz_verify(alpha_handle, arrays[0].tobytes(), arrays[1].tobytes(), arrays[2].tobytes(), arrays[3].tobytes()))
    diff = 0
    left_z = arrays[0].astype(object).ravel().tolist()
    right_z = arrays[1].astype(object).ravel().tolist()
    left_g = arrays[2].astype(object).ravel().tolist()
    right_g = arrays[3].astype(object).ravel().tolist()
    for zv0, zv1, gv0, gv1 in zip(left_z, right_z, left_g, right_g):
        expected = (int(alpha) * ((int(zv0) + int(zv1)) % RING_MOD)) % RING_MOD
        actual = (int(gv0) + int(gv1)) % RING_MOD
        diff |= expected ^ actual
    return diff == 0


def mode_b3_triple_count(batch: int, d_model: int, d_ff: int, blocks: int) -> int:
    if batch < 1 or d_model < 1 or d_ff < 1 or blocks < 1:
        raise ZeonError("MODE_B3 dimensions must be positive")
    per_block = 2 * batch * batch * d_model + 2 * batch * batch + 4 * batch * d_model + 3 * batch + 2 * batch * d_ff
    return per_block * blocks


def generate_beaver_triples(count: int, alpha: int) -> tuple[list[tuple[int, int, int, int, int, int]], list[tuple[int, int, int, int, int, int]]]:
    if count < 0:
        raise ZeonError("triple count must be non-negative")
    party0: list[tuple[int, int, int, int, int, int]] = []
    party1: list[tuple[int, int, int, int, int, int]] = []
    for _ in range(count):
        a = secrets.randbits(64)
        b = secrets.randbits(64)
        c = (a * b) % RING_MOD
        a0, a1 = ring_split_value(a)
        b0, b1 = ring_split_value(b)
        c0, c1 = ring_split_value(c)
        party0.append((a0, b0, c0, (alpha * a0) % RING_MOD, (alpha * b0) % RING_MOD, (alpha * c0) % RING_MOD))
        party1.append((a1, b1, c1, (alpha * a1) % RING_MOD, (alpha * b1) % RING_MOD, (alpha * c1) % RING_MOD))
    return party0, party1


def build_modeb3_bundle(shape: tuple[int, ...], x_share: np.ndarray, gamma_share: np.ndarray, alpha_share: int, triples: list[tuple[int, int, int, int, int, int]], blocks: int, d_ff: int) -> bytes:
    if len(shape) != 2:
        raise ZeonError("MODE_B3 bundles require a rank-2 activation shape")
    batch, d_model = int(shape[0]), int(shape[1])
    x_bytes = np.ascontiguousarray(x_share, dtype="<u8").tobytes()
    g_bytes = np.ascontiguousarray(gamma_share, dtype="<u8").tobytes()
    expected = batch * d_model * 8
    if len(x_bytes) != expected or len(g_bytes) != expected:
        raise ZeonError("MODE_B3 share length does not match shape")
    header = {"batch": batch, "d_model": d_model, "d_ff": int(d_ff), "blocks": int(blocks), "triple_count": len(triples)}
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    parts = [MODEB3_BUNDLE_MAGIC, struct.pack("<I", len(header_bytes)), header_bytes, x_bytes, g_bytes, struct.pack("<Q", int(alpha_share) % RING_MOD)]
    for triple in triples:
        parts.append(struct.pack("<6Q", *[int(v) % RING_MOD for v in triple]))
    return b"".join(parts)


def parse_modeb3_response(blob: bytes) -> tuple[np.ndarray, np.ndarray, dict]:
    raw = bytes(blob)
    if len(raw) < 8 or raw[:4] != MODEB3_RESPONSE_MAGIC:
        raise ZeonError("MODEB3_INVALID: bad MODE_B3 response bundle")
    (header_len,) = struct.unpack_from("<I", raw, 4)
    offset = 8 + header_len
    if len(raw) < offset:
        raise ZeonError("MODEB3_INVALID: truncated MODE_B3 response bundle")
    header = json.loads(raw[8:offset].decode("utf-8"))
    batch = int(header["batch"])
    d_model = int(header["d_model"])
    count = batch * d_model
    expected = offset + 2 * count * 8
    if len(raw) != expected:
        raise ZeonError("MODEB3_INVALID: MODE_B3 response length mismatch")
    z_share = np.frombuffer(raw[offset:offset + count * 8], dtype="<u8").copy().reshape(batch, d_model)
    gamma_share = np.frombuffer(raw[offset + count * 8:expected], dtype="<u8").copy().reshape(batch, d_model)
    return z_share, gamma_share, header
