from __future__ import annotations

import secrets
import struct
from dataclasses import dataclass

import numpy as np

from .errors import ZeonError
from .memory import zeroize_buffer

HAYSTACK_MIN_TRAJECTORIES = 8
HAYSTACK_MAX_TRAJECTORIES = 32


class _LocalSlotHandle:
    def __init__(self, data: bytes) -> None:
        self._buf = bytearray(data)

    def __len__(self) -> int:
        return len(self._buf)

    def as_bytes(self) -> bytes:
        return bytes(self._buf)

    def wipe(self) -> None:
        zeroize_buffer(self._buf)

    def __repr__(self) -> str:
        return f"SecretHandle(len={len(self._buf)})"


@dataclass
class HaystackPack:
    batch: np.ndarray
    real_slot: object
    n_trajectories: int
    latent_shape: tuple[int, ...]


def _slot_handle(slot: int, module: object | None):
    payload = struct.pack("<Q", int(slot))
    factory = getattr(module, "SecretHandle", None) if module is not None else None
    if callable(factory):
        return factory(payload)
    return _LocalSlotHandle(payload)


def _read_slot(handle: object) -> int:
    raw = handle.as_bytes() if hasattr(handle, "as_bytes") else bytes(handle)
    if len(raw) != 8:
        raise ZeonError("HAYSTACK_INVALID: real_slot handle must be 8 bytes")
    return int(struct.unpack("<Q", bytes(raw))[0])


def pack_haystack(
    real: np.ndarray, n_trajectories: int = 16, module: object | None = None
) -> HaystackPack:
    if (
        not HAYSTACK_MIN_TRAJECTORIES
        <= int(n_trajectories)
        <= HAYSTACK_MAX_TRAJECTORIES
    ):
        raise ZeonError(
            f"HAYSTACK_INVALID: trajectory count must be in {HAYSTACK_MIN_TRAJECTORIES}..{HAYSTACK_MAX_TRAJECTORIES}"
        )
    real_array = np.ascontiguousarray(real, dtype="<f2")
    if real_array.size == 0 or real_array.ndim > 4:
        raise ZeonError(
            "HAYSTACK_INVALID: real trajectory must be a non-empty tensor of rank <= 4"
        )
    norm = float(np.linalg.norm(real_array.astype(np.float64)))
    if norm == 0.0:
        raise ZeonError(
            "HAYSTACK_INVALID: real trajectory norm must be nonzero for norm-matched decoys"
        )
    seed = int.from_bytes(secrets.token_bytes(8), "little")
    rng = np.random.default_rng(seed)
    slot = secrets.randbelow(int(n_trajectories))
    batch = np.empty((int(n_trajectories), *real_array.shape), dtype="<f2")
    for index in range(int(n_trajectories)):
        if index == slot:
            batch[index] = real_array
            continue
        decoy = rng.standard_normal(real_array.shape, dtype=np.float64)
        decoy_norm = float(np.linalg.norm(decoy))
        if decoy_norm == 0.0:
            decoy = np.ones(real_array.shape, dtype=np.float64)
            decoy_norm = float(np.linalg.norm(decoy))
        decoy = (decoy * (norm / decoy_norm)).astype("<f2")
        decoy_f64 = decoy.astype(np.float64)
        renorm = float(np.linalg.norm(decoy_f64))
        if renorm > 0.0:
            decoy = (decoy_f64 * (norm / renorm)).astype("<f2")
        batch[index] = decoy
    return HaystackPack(
        batch=batch,
        real_slot=_slot_handle(slot, module),
        n_trajectories=int(n_trajectories),
        latent_shape=tuple(real_array.shape),
    )


def extract_real(batch: np.ndarray, real_slot: object) -> np.ndarray:
    array = np.asarray(batch)
    slot = _read_slot(real_slot)
    if array.ndim == 0 or not 0 <= slot < int(array.shape[0]):
        raise ZeonError("HAYSTACK_INVALID: real_slot out of range for batch")
    result = np.array(array[slot], dtype="<f2", copy=True)
    zeroize_buffer(np.asarray(array))
    return result


def slot_norms(batch: np.ndarray) -> list[float]:
    array = np.asarray(batch, dtype=np.float64)
    return [float(np.linalg.norm(array[index])) for index in range(int(array.shape[0]))]
