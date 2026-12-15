from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import numpy as np

from .backends import TextEncoderBackend, VaeDecoderBackend, verify_file_sha256
from .embeddings import FIXED_TOKEN_COUNT, pad_to_fixed_tokens
from .memory import StageLedger, zeroize_buffer
from .modalities import ModalityCodec
from .zeonp import DTYPE_CODES, build_job_manifest, fresh_job_id, manifest_sha512


class ModeChannel(Protocol):
    def exchange(self, conditioning: np.ndarray) -> np.ndarray: ...


@dataclass(frozen=True)
class PipelineConfig:
    fixed_tokens: int = FIXED_TOKEN_COUNT
    text_model: Path = Path("Qwen3-VL-8B-Instruct-Q4_K_M.gguf")
    vae_model: Path = Path("qwen_image_2.1_vae_bf16.safetensors")
    text_model_sha256: str | None = None
    vae_model_sha256: str | None = None
    mode: str = "A"
    image_width: int = 1024
    image_height: int = 1024
    steps: int = 20
    client_id: str = "client"
    worker_id: str = "worker"
    worker2_id: str | None = None
    operator_hashes: tuple[str, ...] = field(default_factory=tuple)
    tee_policy_sha512: str | None = None
    job_id: bytes = field(default_factory=fresh_job_id)
    seed: bytes | None = None
    modality: str = "text"

    def __post_init__(self) -> None:
        if self.fixed_tokens <= 0:
            raise ValueError("fixed_tokens must be positive")


@dataclass(frozen=True)
class PipelineResult:
    output_png: Path
    fixed_tokens: int
    embedding_dim: int
    latent_shape: tuple[int, ...]
    manifest_sha512: str = ""


class SequentialPipeline:
    def __init__(
        self,
        text_encoder: TextEncoderBackend,
        vae_decoder: VaeDecoderBackend,
        mode_channel: ModeChannel,
        config: PipelineConfig | None = None,
        ledger: StageLedger | None = None,
        codec: ModalityCodec | None = None,
    ) -> None:
        self.text_encoder = text_encoder
        self.vae_decoder = vae_decoder
        self.mode_channel = mode_channel
        self.config = config or PipelineConfig()
        self.ledger = ledger or StageLedger()
        self._codec = codec

    def _encode_conditioning(self, prompt: str) -> np.ndarray:
        return self._encode_conditioning_inner(prompt, None)

    def _encode_conditioning_handle(self, handle: object) -> np.ndarray:
        return self._encode_conditioning_inner(None, handle)

    def _encode_conditioning_inner(self, prompt: str | None, handle: object | None) -> np.ndarray:
        self.ledger.enter("text_encoder")
        try:
            if self.config.text_model_sha256:
                verify_file_sha256(Path(self.config.text_model), self.config.text_model_sha256)
            self.text_encoder.load(self.config.text_model)
            encode_handle = getattr(self.text_encoder, "encode_handle", None)
            if handle is not None and callable(encode_handle):
                raw = encode_handle(handle)
            elif handle is not None:
                raw_bytes = handle.as_bytes()
                try:
                    text = bytes(raw_bytes).decode("utf-8")
                finally:
                    del raw_bytes
                try:
                    raw = self.text_encoder.encode(text)
                finally:
                    del text
            else:
                assert prompt is not None
                raw = self.text_encoder.encode(prompt)
            try:
                return pad_to_fixed_tokens(np.asarray(raw), self.config.fixed_tokens)
            finally:
                if raw is not None:
                    zeroize_buffer(np.asarray(raw))
        finally:
            try:
                self.text_encoder.close()
            finally:
                self.ledger.exit("text_encoder")

    def _bind_manifest(self, conditioning: np.ndarray) -> str:
        bind = getattr(self.mode_channel, "bind_job", None)
        seed = bytearray(self.config.seed if self.config.seed is not None else secrets.token_bytes(32))
        try:
            manifest = build_job_manifest(
                job_id=self.config.job_id,
                mode=self.config.mode,
                image_width=self.config.image_width,
                image_height=self.config.image_height,
                steps=self.config.steps,
                client_id=self.config.client_id,
                worker_id=self.config.worker_id,
                worker2_id=self.config.worker2_id,
                operator_hashes=list(self.config.operator_hashes),
                tee_policy_sha512=self.config.tee_policy_sha512,
                tensor_roles=[
                    {
                        "role": "condition",
                        "dtype": DTYPE_CODES["F16"],
                        "shape": [int(dim) for dim in conditioning.shape],
                        "data_sha256": hashlib.sha256(np.ascontiguousarray(conditioning, dtype="<f2").tobytes()).hexdigest(),
                    }
                ],
                seed=bytes(seed),
            )
        finally:
            zeroize_buffer(seed)
        digest = manifest_sha512(manifest)
        if callable(bind):
            bind(manifest)
        return digest

    def _transmit(self, conditioning: np.ndarray) -> np.ndarray:
        self.ledger.enter("transmit")
        try:
            return self.mode_channel.exchange(conditioning)
        finally:
            self.ledger.exit("transmit")

    def _decode_png(self, latent: np.ndarray, output_png: Path) -> None:
        self.ledger.enter("vae_decoder")
        png = None
        try:
            if self.config.vae_model_sha256:
                verify_file_sha256(Path(self.config.vae_model), self.config.vae_model_sha256)
            self.vae_decoder.load(self.config.vae_model)
            png = bytearray(self.vae_decoder.decode(latent))
            output_png.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(output_png, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, bytes(png))
            finally:
                os.close(fd)
        finally:
            if png is not None:
                zeroize_buffer(png)
            try:
                self.vae_decoder.close()
            finally:
                self.ledger.exit("vae_decoder")

    def run(self, prompt: str, output_png: str | Path) -> PipelineResult:
        if not prompt.strip():
            raise ValueError("prompt must not be empty")
        return self._run_encoded(self._encode_conditioning(prompt), output_png)

    def run_handle(self, handle: object, output_png: str | Path) -> PipelineResult:
        if len(handle) == 0:
            raise ValueError("prompt must not be empty")
        return self._run_encoded(self._encode_conditioning_handle(handle), output_png)

    def run_modality(self, modality: str, data: object, output_png: str | Path, latent_shape: tuple[int, ...] | None = None) -> PipelineResult:
        codec = self._codec if self._codec is not None else ModalityCodec(latent_shape=latent_shape or (64, 16, 16))
        conditioning = codec.encode_tensor(modality, data)
        return self._run_encoded(conditioning, output_png)

    def run_encoded_conditioning(self, conditioning: np.ndarray, output_png: str | Path) -> PipelineResult:
        return self._run_encoded(np.asarray(conditioning, dtype="<f2"), output_png)

    def _run_encoded(self, conditioning: np.ndarray, output_png: str | Path) -> PipelineResult:
        destination = Path(output_png)
        embedding_dim = int(conditioning.shape[1])
        self.ledger.assert_idle()
        manifest_digest = self._bind_manifest(conditioning)
        try:
            latent = self._transmit(conditioning)
        finally:
            zeroize_buffer(conditioning)
        self.ledger.assert_idle()
        try:
            shape = tuple(int(dim) for dim in np.asarray(latent).shape)
            self._decode_png(latent, destination)
        finally:
            zeroize_buffer(np.asarray(latent))
        self.ledger.assert_idle()
        return PipelineResult(output_png=destination, fixed_tokens=self.config.fixed_tokens, embedding_dim=embedding_dim, latent_shape=shape, manifest_sha512=manifest_digest)
