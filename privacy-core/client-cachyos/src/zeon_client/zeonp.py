from __future__ import annotations

import hashlib
import json
import struct
import secrets as _secrets_module

from .errors import FramingError, ZeonError

PROTO_VER = 1
SUITE_ID = 1
HEADER_LEN = 64
FIELD_P = (1 << 64) - 59
MAX_TENSOR_BYTES_CLIENT = 67_108_864
MAX_TENSOR_BYTES_WORKER = 1_073_741_824

MODE_CODES = {"A": 0, "B": 1, "C": 2, "HAYSTACK": 3, "MODE_B3": 4, "B3": 4, "NONE": 255}
SHAPED_BUCKET_LEN = 65536
SHAPED_WIRE_LEN = HEADER_LEN + SHAPED_BUCKET_LEN + 32
DEFAULT_SHAPING_TICK_MS = 50
MSG_TYPES = {
    "HELLO_CLIENT": 0x00,
    "HELLO_SERVER": 0x01,
    "FINISHED_CLIENT": 0x02,
    "FINISHED_SERVER": 0x03,
    "JOB_MANIFEST": 0x10,
    "MANIFEST_ACK": 0x11,
    "TENSOR_CONDITION": 0x12,
    "TENSOR_INPUT": 0x13,
    "TENSOR_NOISE": 0x14,
    "STEP_COMMIT": 0x20,
    "TENSOR_LATENT": 0x21,
    "ATTESTATION_CHUNK": 0x30,
    "SHARE_OFFER": 0x31,
    "HAYSTACK_BATCH": 0x32,
    "SHARE_TENSOR": 0x40,
    "MPC_OPENING": 0x41,
    "MPC_STEP_DONE": 0x42,
    "MODEB3_PEER_ROUND": 0x43,
    "RESULT_LATENT": 0x50,
    "RESULT_DONE": 0x51,
    "HAYSTACK_RESULT": 0x52,
    "KEY_RELEASE": 0x60,
    "ERROR": 0x7E,
    "CLOSE": 0x7F,
    "CHAFF": 0xFF,
}
DTYPE_CODES = {"F16": 1, "BF16": 2, "F32": 3, "I64": 4, "I32": 5, "U8": 6, "BOOL": 7}
DTYPE_NAMES = {code: name for name, code in DTYPE_CODES.items()}
DTYPE_ELEM_BYTES = {"F16": 2, "BF16": 2, "F32": 4, "I64": 8, "I32": 4, "U8": 1, "BOOL": 1}
FLAG_CONTINUOUS = 1
FLAG_SHARE = 2
FLAG_NO_CONVERT = 4

ERROR_CODES = {
    "OK": 0x0000,
    "BAD_MAGIC": 0x1001,
    "BAD_VERSION": 0x1002,
    "FRAME_TOO_LARGE": 0x1003,
    "FRAME_TRUNCATED": 0x1004,
    "BAD_HEADER_CRC": 0x1005,
    "SEQ_MISMATCH": 0x1006,
    "EPOCH_SKIP": 0x1007,
    "AEAD_AUTH_FAIL": 0x1008,
    "BAD_PADDING_LEN": 0x1009,
    "UNKNOWN_MSG_TYPE": 0x100A,
    "WRONG_DIRECTION": 0x100B,
    "HANDSHAKE_STATE": 0x100C,
    "X25519_BAD_POINT": 0x100D,
    "MLKEM_FAIL": 0x100E,
    "MLDSA_VERIFY_FAIL": 0x100F,
    "TRANSCRIPT_MISMATCH": 0x1010,
    "PIN_MISMATCH": 0x1011,
    "ATTESTATION_REJECT": 0x1012,
    "MANIFEST_INVALID": 0x1013,
    "TENSOR_HEADER_INVALID": 0x1014,
    "TENSOR_HASH_MISMATCH": 0x1015,
    "TENSOR_TOO_LARGE": 0x1016,
    "FRAG_INVALID": 0x1017,
    "VAULT_PARAMS_INVALID": 0x1018,
    "VAULT_UNWRAP_FAIL": 0x1019,
    "WEAK_PASSPHRASE": 0x101A,
    "COOKIE_INVALID": 0x101B,
    "SLH_VERIFY_FAIL": 0x101C,
    "HPKE_FAIL": 0x101D,
    "SPDZ_MAC_FAIL": 0x101E,
    "HAYSTACK_INVALID": 0x101F,
    "PROVIDER_ERROR": 0x2001,
    "PROVIDER_TIMEOUT": 0x2002,
    "MODE_NOT_ALLOWED": 0x3001,
    "PROVIDER_NOT_INDEPENDENT": 0x3002,
    "INTERNAL": 0x7FFF,
}

PRIVACY_LABELS = {
    "A": "Mode A: worker sees prompt-equivalent embeddings and can recompute the output image (0-bit cryptographic privacy)",
    "B": "Mode B: cryptographic sharing across two independent providers, feasible only in the scoped corner of the architecture proofs",
    "C": "Mode C: hardware-attested (vendor-rooted) execution",
    "HAYSTACK": "Haystack-N: single worker executes the whole batch in RAM/VRAM; at best 1/N trajectory ambiguity for the real prompt under full host inspection (no cryptographic privacy)",
    "MODE_B3": "Mode B3: limb-split Z2^64 two-server 2PC with peer non-linearities and SPDZ MACs across two independent providers (scoped polynomial block semantics; Beaver triples are client-supplied correlated randomness, evaluation is peer-to-peer)",
}

_ZTENSOR_MAGIC = b"ZTEN"
_ZTENSOR_HEADER = struct.Struct("<4sBBBB8IQQ32sI4s")
assert _ZTENSOR_HEADER.size == 96

_CRC32C_TABLE = []
for _byte in range(256):
    _crc = _byte
    for _ in range(8):
        _crc = (_crc >> 1) ^ (0x82F63B78 if _crc & 1 else 0)
    _CRC32C_TABLE.append(_crc & 0xFFFFFFFF)


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    value = crc
    for byte in data:
        value = _CRC32C_TABLE[(value ^ byte) & 0xFF] ^ (value >> 8)
    return (value ^ 0xFFFFFFFF) & 0xFFFFFFFF


def ztensor_build(dtype: str, shape: tuple[int, ...], data: bytes, flags: int = FLAG_CONTINUOUS) -> bytes:
    name = dtype.upper()
    if name not in DTYPE_ELEM_BYTES or name == "BOOL":
        raise FramingError(f"dtype {dtype!r} is not allowed on the wire")
    if not 1 <= len(shape) <= 4:
        raise FramingError("ZTENSOR1 wire tensors must have rank 1..4")
    if any(dim <= 0 for dim in shape):
        raise FramingError("ZTENSOR1 dimensions must be positive")
    count = 1
    for dim in shape:
        count *= dim
    if len(data) != count * DTYPE_ELEM_BYTES[name]:
        if count * DTYPE_ELEM_BYTES[name] > MAX_TENSOR_BYTES_WORKER:
            raise FramingError("tensor exceeds maximum size")
        raise FramingError("data length does not match shape and dtype")
    digest = hashlib.sha256(bytes(data)).digest()
    padded_shape = tuple(shape) + (0,) * (8 - len(shape))
    prefix = _ZTENSOR_HEADER.pack(_ZTENSOR_MAGIC, 1, DTYPE_CODES[name], len(shape), flags, *padded_shape, count, len(data), digest, 0, b"\x00" * 4)
    crc = crc32c(prefix[:88])
    header = _ZTENSOR_HEADER.pack(_ZTENSOR_MAGIC, 1, DTYPE_CODES[name], len(shape), flags, *padded_shape, count, len(data), digest, crc, b"\x00" * 4)
    return header + bytes(data)


def ztensor_parse(blob: bytes) -> dict:
    raw = bytes(blob)
    if len(raw) < 96:
        raise FramingError("ZTENSOR1 shorter than header")
    magic, version, dtype_code, rank, flags, *rest = _ZTENSOR_HEADER.unpack_from(raw, 0)
    shape_raw = rest[:8]
    num_elements, data_len, digest, header_crc, reserved = rest[8], rest[9], rest[10], rest[11], rest[12]
    if magic != _ZTENSOR_MAGIC:
        raise FramingError("bad ZTENSOR1 magic")
    if version != 1:
        raise FramingError("unsupported ZTENSOR1 version")
    if crc32c(raw[:88]) != header_crc:
        raise FramingError("ZTENSOR1 header CRC mismatch")
    if reserved != b"\x00" * 4:
        raise FramingError("ZTENSOR1 reserved bytes must be zero")
    if dtype_code not in DTYPE_NAMES or DTYPE_NAMES[dtype_code] in ("INVALID", "BOOL"):
        raise FramingError("ZTENSOR1 dtype not allowed on the wire")
    dtype = DTYPE_NAMES[dtype_code]
    if not 1 <= rank <= 4:
        raise FramingError("ZTENSOR1 rank out of range")
    if any(dim <= 0 for dim in shape_raw[:rank]) or any(dim != 0 for dim in shape_raw[rank:]):
        raise FramingError("ZTENSOR1 shape invalid")
    count = 1
    for dim in shape_raw[:rank]:
        count *= dim
    if count != num_elements:
        raise FramingError("ZTENSOR1 num_elements mismatch")
    if data_len != count * DTYPE_ELEM_BYTES[dtype]:
        raise FramingError("ZTENSOR1 data_len mismatch")
    if len(raw) != 96 + data_len:
        raise FramingError("ZTENSOR1 total length mismatch")
    data = raw[96:]
    if hashlib.sha256(data).digest() != digest:
        raise FramingError("ZTENSOR1 data sha256 mismatch")
    if not flags & FLAG_CONTINUOUS:
        raise FramingError("ZTENSOR1 CONTINUOUS flag must be set")
    return {"dtype": dtype, "dtype_code": dtype_code, "shape": tuple(shape_raw[:rank]), "flags": flags, "sha256": digest, "data": data}


def f64_bits(value: float) -> str:
    bits = struct.unpack("<Q", struct.pack("<d", float(value)))[0]
    return format(bits, "016x")


def step_t_bits(steps: int) -> list[str]:
    if not 1 <= steps <= 64:
        raise ZeonError("steps must be in 1..64")
    return [f64_bits(1.0 - index / steps) for index in range(steps + 1)]


def t_bits_at(index: int, steps: int) -> str:
    schedule = step_t_bits(steps)
    if not 0 <= index <= steps:
        raise ZeonError("schedule index out of range")
    return schedule[index]


def fresh_job_id() -> bytes:
    while True:
        candidate = _secrets_module.token_bytes(16)
        if candidate != b"\x00" * 16:
            return candidate


def assert_providers_independent(manifests: list[dict]) -> None:
    if len(manifests) != 2:
        raise ZeonError("Mode B requires exactly two provider manifests")
    first, second = manifests
    if first.get("provider_id") and first.get("provider_id") == second.get("provider_id"):
        raise ZeonError("PROVIDER_NOT_INDEPENDENT: providers share provider_id")
    if first.get("operator_id") and first.get("operator_id") == second.get("operator_id"):
        raise ZeonError("PROVIDER_NOT_INDEPENDENT: providers share operator_id")
    if first.get("parent_id") is not None and first.get("parent_id") == second.get("parent_id"):
        raise ZeonError("PROVIDER_NOT_INDEPENDENT: providers share parent_id")
    if first.get("parent_id") and first.get("parent_id") == second.get("operator_id"):
        raise ZeonError("PROVIDER_NOT_INDEPENDENT: provider parent is the other operator")
    if second.get("parent_id") and second.get("parent_id") == first.get("operator_id"):
        raise ZeonError("PROVIDER_NOT_INDEPENDENT: provider parent is the other operator")


def build_job_manifest(
    *,
    job_id: bytes,
    mode: str,
    image_width: int,
    image_height: int,
    steps: int,
    client_id: str,
    worker_id: str,
    worker2_id: str | None,
    operator_hashes: list[str],
    tee_policy_sha512: str | None,
    tensor_roles: list[dict],
    seed: bytes,
) -> bytes:
    mode = mode.upper()
    if mode == "B3":
        mode = "MODE_B3"
    if mode not in ("A", "B", "C", "HAYSTACK", "MODE_B3"):
        raise ZeonError(f"MANIFEST_INVALID: unknown mode {mode!r}")
    if len(job_id) != 16 or job_id == b"\x00" * 16:
        raise ZeonError("MANIFEST_INVALID: job_id must be 16 non-zero bytes")
    for label, dim in (("width", image_width), ("height", image_height)):
        if dim % 32 != 0 or not 256 <= dim <= 2048:
            raise ZeonError(f"MANIFEST_INVALID: image {label} must be a multiple of 32 in 256..2048")
    if mode in ("B", "MODE_B3") and not worker2_id:
        raise ZeonError("MANIFEST_INVALID: Mode B requires worker2_id")
    if mode == "C" and not tee_policy_sha512:
        raise ZeonError("MANIFEST_INVALID: Mode C requires tee_policy_sha512")
    for role in tensor_roles:
        if role.get("dtype") not in (1, 2, 3, 4, 5, 6):
            raise ZeonError("MANIFEST_INVALID: tensor role dtype out of range")
        if not 1 <= len(role.get("shape") or []) <= 4:
            raise ZeonError("MANIFEST_INVALID: tensor role shape rank out of range")
    manifest = {
        "protocol": "ZEONP1/1",
        "job_id": job_id.hex(),
        "mode": mode,
        "suite": 1,
        "image": {"width": image_width, "height": image_height},
        "steps": steps,
        "step_t_bits": step_t_bits(steps),
        "sampler": "euler",
        "providers": {"client_id": client_id, "worker_id": worker_id, "worker2_id": worker2_id, "operator_hashes": list(operator_hashes)},
        "tee_policy_sha512": tee_policy_sha512,
        "tensor_roles": tensor_roles,
        "seed_commitment_sha256": hashlib.sha256(seed + job_id).hexdigest(),
        "max_tensor_bytes_client": MAX_TENSOR_BYTES_CLIENT,
        "max_tensor_bytes_worker": MAX_TENSOR_BYTES_WORKER,
    }
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


def manifest_sha512(manifest_bytes: bytes) -> str:
    return hashlib.sha512(bytes(manifest_bytes)).hexdigest()


def build_step_commit(seg_index: int, t_end_bits_hex: str, latent_ztensor: bytes, steps_done: int) -> bytes:
    info = ztensor_parse(latent_ztensor)
    payload = {"seg_index": seg_index, "t_end_bits": t_end_bits_hex, "latent_sha256": info["sha256"].hex(), "steps_done": steps_done}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def derive_attest_nonce(h_final: bytes, job_id: bytes) -> bytes:
    return hashlib.sha512(b"ZEONP1 attest" + bytes(h_final) + bytes(job_id)).digest()[:32]
