from __future__ import annotations

import numpy as np

from .errors import PromptTooLongError, ZeonError

FIXED_TOKEN_COUNT = 512
TEXT_ENCODER_MODEL = "Qwen3-VL-8B-Instruct-Q4_K_M.gguf"
VAE_MODEL = "qwen_image_2.1_vae_bf16.safetensors"
DIFFUSION_MODEL_HINT = "qwen_image_2.1-Q4_K_M.gguf"


def pad_to_fixed_tokens(embeddings: np.ndarray, fixed_tokens: int = FIXED_TOKEN_COUNT) -> np.ndarray:
    array = np.asarray(embeddings)
    if array.ndim != 2:
        raise ZeonError(f"embeddings must be rank 2, got rank {array.ndim}")
    if fixed_tokens <= 0:
        raise ValueError("fixed_tokens must be positive")
    if array.shape[0] > fixed_tokens:
        raise PromptTooLongError(f"prompt produced {array.shape[0]} tokens, fixed budget is {fixed_tokens}")
    padded = np.zeros((fixed_tokens, array.shape[1]), dtype=array.dtype)
    if array.shape[0]:
        padded[: array.shape[0]] = array
    return padded
