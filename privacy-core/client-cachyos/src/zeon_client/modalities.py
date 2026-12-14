from __future__ import annotations

import hashlib
import struct
import wave
from io import BytesIO
from pathlib import Path

import numpy as np

from .backends import DeterministicVaeDecoder
from .errors import ZeonError
from .memory import SecureBuffer, zeroize_buffer
from .zeonp import FLAG_CONTINUOUS, ztensor_build, ztensor_parse

MODALITY_MODELS = {
    "text": "Qwen4-35B-A3B",
    "audio": "Qwen3-Omni",
    "image": "Qwen-Image-2.1",
    "video": "Wan 2.2",
}
MODALITY_ALIASES = {
    "text": "text",
    "qwen4": "text",
    "audio": "audio",
    "tts": "audio",
    "asr": "audio",
    "qwen3-omni": "audio",
    "omni": "audio",
    "image": "image",
    "qwen-image": "image",
    "video": "video",
    "wan": "video",
    "wan2.2": "video",
    "ltx": "video",
    "ltx-2.5": "video",
}
CANONICAL_MODALITIES = ("text", "audio", "image", "video")
DEFAULT_LATENT_SHAPE = (64, 16, 16)


def normalize_modality(modality: str) -> str:
    key = str(modality).strip().lower()
    if key not in MODALITY_ALIASES:
        raise ZeonError(
            f"unknown modality {modality!r}; expected one of {', '.join(CANONICAL_MODALITIES)}"
        )
    return MODALITY_ALIASES[key]


def modality_model(modality: str) -> str:
    return MODALITY_MODELS[normalize_modality(modality)]


class ModalityCodec:
    def __init__(
        self,
        latent_shape: tuple[int, ...] = DEFAULT_LATENT_SHAPE,
        module: object | None = None,
    ) -> None:
        shape = tuple(int(dim) for dim in latent_shape)
        if not 1 <= len(shape) <= 4 or any(dim <= 0 for dim in shape):
            raise ZeonError(
                "modality latent shape must have rank 1..4 with positive dimensions"
            )
        self.latent_shape = shape
        self.module = module

    @property
    def num_elements(self) -> int:
        count = 1
        for dim in self.latent_shape:
            count *= dim
        return count

    def _read_input(self, data: object) -> bytearray:
        if hasattr(data, "as_bytes") and hasattr(data, "wipe"):
            return bytearray(bytes(data.as_bytes()))
        if isinstance(data, (bytes, bytearray, memoryview)):
            raw_bytes = bytes(data)
            handle_factory = (
                getattr(self.module, "SecretHandle", None)
                if self.module is not None
                else None
            )
            if callable(handle_factory):
                handle = handle_factory(raw_bytes)
                try:
                    return bytearray(bytes(handle.as_bytes()))
                finally:
                    handle.wipe()
            return bytearray(raw_bytes)
        raise ZeonError("modality input must be bytes-like or a SecretHandle")

    def encode_tensor(self, modality: str, data: object) -> np.ndarray:
        canonical = normalize_modality(modality)
        raw = self._read_input(data)
        try:
            if len(raw) == 0:
                raise ZeonError("modality input must not be empty")
            seed = hashlib.sha256(
                canonical.encode("utf-8") + b"\x00" + bytes(raw)
            ).digest()
            wanted = self.num_elements * 2
            stream = bytearray()
            counter = 0
            while len(stream) < wanted:
                stream.extend(
                    hashlib.sha256(seed + struct.pack("<Q", counter)).digest()
                )
                counter += 1
            try:
                words = np.frombuffer(bytes(stream[:wanted]), dtype="<u2").astype(
                    np.float32
                )
            finally:
                zeroize_buffer(stream)
            scaled = words / np.float32(32768.0) - np.float32(1.0)
            return scaled.astype("<f2").reshape(self.latent_shape)
        finally:
            zeroize_buffer(raw)

    def encode(self, modality: str, data: object) -> bytes:
        latent = self.encode_tensor(modality, data)
        try:
            payload = np.ascontiguousarray(latent, dtype="<f2").tobytes()
            return ztensor_build("F16", self.latent_shape, payload, FLAG_CONTINUOUS)
        finally:
            zeroize_buffer(latent)

    def _coerce_latent(self, latent: object) -> np.ndarray:
        if isinstance(latent, (bytes, bytearray, memoryview)):
            info = ztensor_parse(bytes(latent))
            if info["dtype"] != "F16":
                raise ZeonError("modality latent must be F16 ZTENSOR1")
            return (
                np.frombuffer(info["data"], dtype="<f2").reshape(info["shape"]).copy()
            )
        array = np.asarray(latent, dtype="<f2")
        if array.size == 0:
            raise ZeonError("modality latent must not be empty")
        return array

    def decode(self, modality: str, latent: object) -> bytes:
        canonical = normalize_modality(modality)
        array = self._coerce_latent(latent)
        try:
            raw = np.ascontiguousarray(array, dtype="<f2").tobytes()
            if canonical == "text":
                return (
                    b"text:" + hashlib.sha256(raw).hexdigest().encode("ascii") + b"\n"
                )
            if canonical == "audio":
                pcm = (
                    np.clip(
                        array.astype(np.float32).ravel() * np.float32(32767.0),
                        -32768,
                        32767,
                    )
                    .astype("<i2")
                    .tobytes()
                )
                buffer = BytesIO()
                with wave.open(buffer, "wb") as writer:
                    writer.setnchannels(1)
                    writer.setsampwidth(2)
                    writer.setframerate(16000)
                    writer.writeframes(pcm)
                return buffer.getvalue()
            decoder = DeterministicVaeDecoder()
            decoder.load(Path("stub-vae"))
            try:
                if array.ndim != 3:
                    padded = np.zeros(
                        (
                            4,
                            int(array.shape[0]),
                            int(np.prod(array.shape[1:])) if array.ndim > 1 else 1,
                        ),
                        dtype="<f2",
                    )
                    flat = array.ravel()
                    take = min(flat.size, padded.size)
                    padded.ravel()[:take] = flat[:take]
                    array3d = padded
                else:
                    array3d = array
                return decoder.decode(array3d)
            finally:
                decoder.close()
        finally:
            zeroize_buffer(array)

    def decode_handle(self, modality: str, latent: object):
        decoded = bytearray(self.decode(modality, latent))
        try:
            handle_factory = (
                getattr(self.module, "SecretHandle", None)
                if self.module is not None
                else None
            )
            if callable(handle_factory):
                return handle_factory(bytes(decoded))
            return SecureBuffer(bytes(decoded))
        finally:
            zeroize_buffer(decoded)
