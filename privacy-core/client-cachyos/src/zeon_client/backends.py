from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol

import numpy as np
from PIL import Image

from .embeddings import TEXT_ENCODER_MODEL, VAE_MODEL
from .errors import BackendError, BackendUnavailable, ZeonError
from .memory import zeroize_buffer
from .tensor_framing import decode_tensor, encode_tensor


class TextEncoderBackend(Protocol):
    def load(self, model_path: Path) -> None: ...

    def encode(self, prompt: str) -> np.ndarray: ...

    def close(self) -> None: ...


class VaeDecoderBackend(Protocol):
    def load(self, model_path: Path) -> None: ...

    def decode(self, latent: np.ndarray) -> bytes: ...

    def close(self) -> None: ...


class LocalFinisher(Protocol):
    def finish(self, latent: np.ndarray, stop_t: int) -> np.ndarray: ...


def _scrubbed_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for name in ("PATH", "HOME", "LANG", "LC_ALL"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _private_temp_dir() -> tempfile.TemporaryDirectory:
    base = Path("/dev/shm") if Path("/dev/shm").is_dir() else None
    try:
        return tempfile.TemporaryDirectory(prefix="zeon-client-", dir=base)
    except OSError:
        return tempfile.TemporaryDirectory(prefix="zeon-client-")


def _run_helper(argv: list[str], stdin_data: bytes, timeout: float = 3600.0) -> bytes:
    with _private_temp_dir() as raw_dir:
        output = Path(raw_dir) / "helper-output.bin"
        with output.open("wb") as handle:
            proc = subprocess.run(argv, input=stdin_data, stdout=handle, stderr=subprocess.PIPE, env=_scrubbed_env(), timeout=timeout, check=False)
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace")[-2000:]
            raise BackendError(f"helper {argv[0]!r} exited {proc.returncode}: {detail}")
        return output.read_bytes()


class DeterministicTextEncoder:
    name = "deterministic-stub"

    def __init__(self, embedding_dim: int = 4096) -> None:
        if embedding_dim <= 0:
            raise ValueError("embedding_dim must be positive")
        self.embedding_dim = embedding_dim
        self.loaded = False
        self.model_path: Path | None = None
        self._last: np.ndarray | None = None

    def load(self, model_path: Path) -> None:
        self.model_path = Path(model_path)
        self.loaded = True

    def encode(self, prompt: str) -> np.ndarray:
        if not self.loaded:
            raise BackendError("text encoder is not loaded")
        tokens = [word for word in prompt.split() if word] or ["<empty>"]
        rows = []
        for index, token in enumerate(tokens):
            seed = int.from_bytes(hashlib.sha256(f"{index}:{token}".encode()).digest()[:8], "little")
            rng = np.random.default_rng(seed)
            rows.append(rng.standard_normal(self.embedding_dim, dtype=np.float32).astype("<f2"))
        result = np.stack(rows).astype("<f2", copy=False)
        self._last = result
        return result

    def close(self) -> None:
        if self._last is not None:
            zeroize_buffer(self._last)
            self._last = None
        self.loaded = False

    @property
    def last_output(self) -> np.ndarray | None:
        return self._last

    def encode_handle(self, handle: object) -> np.ndarray:
        raw = handle.as_bytes()
        try:
            text = bytes(raw).decode("utf-8")
        finally:
            del raw
        try:
            return self.encode(text)
        finally:
            del text


class DeterministicVaeDecoder:
    name = "deterministic-stub"
    upscale = 8
    estimated_ram_bytes = 350 * 1024 * 1024

    def __init__(self) -> None:
        self.loaded = False
        self.model_path: Path | None = None
        self._last_png: bytearray | None = None

    def load(self, model_path: Path) -> None:
        self.model_path = Path(model_path)
        self.loaded = True

    def decode(self, latent: np.ndarray) -> bytes:
        if not self.loaded:
            raise BackendError("VAE decoder is not loaded")
        array = np.asarray(latent, dtype=np.float32)
        if array.ndim != 3:
            raise BackendError(f"latent must have shape [channels, height, width], got {array.shape}")
        channels, height, width = array.shape
        image = np.full((height, width, 4), 255, dtype=np.uint8)
        for channel in range(min(channels, 4)):
            plane = array[channel]
            low = float(plane.min())
            high = float(plane.max())
            if high <= low:
                scaled = np.full(plane.shape, 128, dtype=np.uint8)
            else:
                scaled = np.clip((plane - low) * (255.0 / (high - low)), 0, 255).astype(np.uint8)
            image[:, :, channel] = scaled
        upscaled = np.repeat(np.repeat(image, self.upscale, axis=0), self.upscale, axis=1)
        import io

        buffer = io.BytesIO()
        Image.fromarray(upscaled, mode="RGBA").save(buffer, format="PNG")
        self._last_png = bytearray(buffer.getvalue())
        return bytes(self._last_png)

    def close(self) -> None:
        if self._last_png is not None:
            zeroize_buffer(self._last_png)
            self._last_png = None
        self.loaded = False

    @property
    def last_png(self) -> bytearray | None:
        return self._last_png


class StubLocalFinisher:
    def finish(self, latent: np.ndarray, stop_t: int) -> np.ndarray:
        if stop_t < 0:
            raise ZeonError("stop_t must be non-negative")
        scale = float(stop_t) / float(stop_t + 1) if stop_t else 0.0
        return (np.asarray(latent, dtype=np.float32) * np.float32(scale)).astype("<f2")


def verify_file_sha256(path: Path, expected_hex: str) -> None:
    candidate = Path(path)
    if not candidate.is_file():
        raise BackendUnavailable(f"model file not found for weight pin verification: {candidate}")
    digest = hashlib.sha256()
    with candidate.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest().lower() != str(expected_hex).lower():
        raise BackendUnavailable(f"weight integrity pin mismatch for {candidate}: sha256 does not match manifest")


def _require_binary(binary: str | Path) -> str:
    resolved = shutil.which(str(binary)) if not Path(str(binary)).is_absolute() else (str(binary) if Path(str(binary)).is_file() else None)
    if resolved is None:
        raise BackendUnavailable(f"helper binary not found: {binary}")
    return resolved


def _require_model(model_path: Path, expected_suffix: str) -> Path:
    path = Path(model_path)
    if not path.is_file():
        raise BackendUnavailable(f"model file not found: {path}")
    if path.suffix != expected_suffix:
        raise BackendUnavailable(f"model must be a {expected_suffix} file: {path}")
    return path


def render_argv(template: list[str], model_path: Path) -> list[str]:
    return [part.replace("{model}", str(model_path)) for part in template]


class SubprocessTextEncoder:
    name = "subprocess-helper"

    def __init__(self, helper_argv: list[str], embedding_dim: int = 4096) -> None:
        if not helper_argv:
            raise ValueError("helper argv must not be empty")
        self.helper_argv = list(helper_argv)
        self.embedding_dim = embedding_dim
        self.loaded = False
        self.model_path: Path | None = None
        self._last: np.ndarray | None = None

    @property
    def expected_model_name(self) -> str:
        return TEXT_ENCODER_MODEL

    def load(self, model_path: Path) -> None:
        self.model_path = _require_model(Path(model_path), ".gguf")
        self.helper_argv[0] = _require_binary(self.helper_argv[0].replace("{model}", str(self.model_path)))
        self.loaded = True

    def encode(self, prompt: str) -> np.ndarray:
        if not self.loaded or self.model_path is None:
            raise BackendError("text encoder is not loaded")
        argv = render_argv(self.helper_argv, self.model_path)
        raw = bytearray(_run_helper(argv, prompt.encode("utf-8")))
        try:
            values = np.frombuffer(bytes(raw), dtype="<f2").copy()
        finally:
            zeroize_buffer(raw)
        if values.size == 0 or values.size % self.embedding_dim:
            raise BackendError("text helper output is not a whole number of embedding rows")
        result = values.reshape(-1, self.embedding_dim)
        self._last = result
        return result

    def close(self) -> None:
        if self._last is not None:
            zeroize_buffer(self._last)
            self._last = None
        self.loaded = False


    def encode_handle(self, handle: object) -> np.ndarray:
        if not self.loaded or self.model_path is None:
            raise BackendError("text encoder is not loaded")
        argv = render_argv(self.helper_argv, self.model_path)
        with _private_temp_dir() as raw_dir:
            output = Path(raw_dir) / "helper-output.bin"
            with output.open("wb") as out_handle:
                proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out_handle, stderr=subprocess.PIPE, env=_scrubbed_env())
                assert proc.stdin is not None
                try:
                    handle.write_to_fd(proc.stdin.fileno())
                finally:
                    proc.stdin.close()
                stderr = proc.stderr.read() if proc.stderr is not None else b""
                proc.wait(timeout=3600.0)
            if proc.returncode != 0:
                detail = (stderr or b"").decode("utf-8", "replace")[-2000:]
                raise BackendError(f"helper {argv[0]!r} exited {proc.returncode}: {detail}")
            raw = bytearray(output.read_bytes())
        try:
            values = np.frombuffer(bytes(raw), dtype="<f2").copy()
        finally:
            zeroize_buffer(raw)
        if values.size == 0 or values.size % self.embedding_dim:
            raise BackendError("text helper output is not a whole number of embedding rows")
        result = values.reshape(-1, self.embedding_dim)
        self._last = result
        return result


class SubprocessVaeDecoder:
    name = "subprocess-helper"
    estimated_ram_bytes = 350 * 1024 * 1024

    def __init__(self, helper_argv: list[str]) -> None:
        if not helper_argv:
            raise ValueError("helper argv must not be empty")
        self.helper_argv = list(helper_argv)
        self.loaded = False
        self.model_path: Path | None = None
        self._last_png: bytearray | None = None

    @property
    def expected_model_name(self) -> str:
        return VAE_MODEL

    def load(self, model_path: Path) -> None:
        path = Path(model_path)
        if not path.is_file():
            raise BackendUnavailable(f"VAE model file not found: {path}")
        self.model_path = path
        self.helper_argv[0] = _require_binary(self.helper_argv[0].replace("{model}", str(path)))
        self.loaded = True

    def decode(self, latent: np.ndarray) -> bytes:
        if not self.loaded or self.model_path is None:
            raise BackendError("VAE decoder is not loaded")
        argv = render_argv(self.helper_argv, self.model_path)
        frame = bytearray(encode_tensor(np.asarray(latent), dtype="f16"))
        try:
            raw = bytearray(_run_helper(argv, bytes(frame)))
        finally:
            zeroize_buffer(frame)
        try:
            if not bytes(raw[:8]) == b"\x89PNG\r\n\x1a\n":
                raise BackendError("VAE helper did not return PNG bytes")
            result = bytes(raw)
        finally:
            self._last_png = raw
        return result

    def close(self) -> None:
        if self._last_png is not None:
            zeroize_buffer(self._last_png)
            self._last_png = None
        self.loaded = False


class SubprocessLocalFinisher:
    def __init__(self, helper_argv: list[str]) -> None:
        if not helper_argv:
            raise ValueError("helper argv must not be empty")
        self.helper_argv = list(helper_argv)
        self.helper_argv[0] = _require_binary(self.helper_argv[0])

    def finish(self, latent: np.ndarray, stop_t: int) -> np.ndarray:
        frame = bytearray(encode_tensor(np.asarray(latent), dtype="f16"))
        argv = [part.replace("{stop_t}", str(stop_t)) for part in self.helper_argv]
        try:
            raw = bytearray(_run_helper(argv, bytes(frame)))
        finally:
            zeroize_buffer(frame)
        try:
            return decode_tensor(bytes(raw)).tensor
        finally:
            zeroize_buffer(raw)
