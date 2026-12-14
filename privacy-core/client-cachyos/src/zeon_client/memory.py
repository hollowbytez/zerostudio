from __future__ import annotations

import ctypes
import ctypes.util

import numpy as np

from .errors import MemoryOverlapError

_LIBC = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_HEAVY_STAGES = frozenset({"text_encoder", "vae_decoder", "local_diffusion"})


def _memset(address: int, size: int) -> None:
    if size:
        _LIBC.memset(ctypes.c_void_p(address), 0, ctypes.c_size_t(size))


def zeroize_buffer(target: object) -> None:
    if isinstance(target, SecureBuffer):
        target.close()
        return
    if isinstance(target, np.ndarray):
        if target.size == 0:
            return
        target.flat[:] = 0
        if target.flags["C_CONTIGUOUS"]:
            _memset(target.ctypes.data, target.nbytes)
        return
    if isinstance(target, bytearray):
        if target:
            _memset(ctypes.addressof((ctypes.c_char * len(target)).from_buffer(target)), len(target))
        return
    if isinstance(target, memoryview):
        if target.readonly:
            raise TypeError("cannot zeroize a read-only memoryview")
        if target.nbytes:
            raw = np.frombuffer(target, dtype=np.uint8)
            raw.flat[:] = 0
            if target.contiguous:
                _memset(raw.ctypes.data, raw.nbytes)
        return
    raise TypeError(f"cannot zeroize {type(target).__name__}")


def wipe(data: object) -> None:
    zeroize_buffer(data)


class SecureBuffer:
    def __init__(self, data: bytes | bytearray = b"") -> None:
        self._buf = bytearray(data)
        self._closed = False
        self._mlocked = False
        if self._buf:
            try:
                if _LIBC.mlock(ctypes.c_void_p(ctypes.addressof((ctypes.c_char * len(self._buf)).from_buffer(self._buf))), ctypes.c_size_t(len(self._buf))) == 0:
                    self._mlocked = True
            except (ValueError, OSError):
                self._mlocked = False

    @property
    def closed(self) -> bool:
        return self._closed

    def __len__(self) -> int:
        return len(self._buf)

    def bytes(self) -> bytes:
        if self._closed:
            raise ValueError("SecureBuffer is closed")
        return bytes(self._buf)

    def mutable(self) -> bytearray:
        if self._closed:
            raise ValueError("SecureBuffer is closed")
        return self._buf

    def close(self) -> None:
        if self._closed:
            return
        if self._buf:
            address = ctypes.addressof((ctypes.c_char * len(self._buf)).from_buffer(self._buf))
            _memset(address, len(self._buf))
            if self._mlocked:
                _LIBC.munlock(ctypes.c_void_p(address), ctypes.c_size_t(len(self._buf)))
                self._mlocked = False
        self._closed = True

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class StageLedger:
    def __init__(self) -> None:
        self._live: set[str] = set()
        self.events: list[tuple[str, str]] = []

    @property
    def live(self) -> frozenset[str]:
        return frozenset(self._live)

    def enter(self, stage: str) -> None:
        if stage in _HEAVY_STAGES:
            others = self._live & _HEAVY_STAGES
            if others:
                raise MemoryOverlapError(f"heavy stage {stage!r} overlaps live stage(s) {sorted(others)}")
        self._live.add(stage)
        self.events.append(("enter", stage))

    def exit(self, stage: str) -> None:
        self._live.discard(stage)
        self.events.append(("exit", stage))

    def assert_idle(self) -> None:
        if self._live & _HEAVY_STAGES:
            raise MemoryOverlapError(f"heavy stage(s) still live: {sorted(self._live & _HEAVY_STAGES)}")
