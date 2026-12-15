import numpy as np
import pytest

from zeon_client.embeddings import FIXED_TOKEN_COUNT, pad_to_fixed_tokens
from zeon_client.errors import PromptTooLongError
from zeon_client.tensor_framing import encode_tensor


def test_padding_to_fixed_shape_and_zero_rows():
    emb = np.ones((3, 8), dtype="<f2")
    padded = pad_to_fixed_tokens(emb, fixed_tokens=16)
    assert padded.shape == (16, 8)
    np.testing.assert_array_equal(padded[:3], emb)
    assert np.all(padded[3:] == 0)


def test_padding_invariance_wire_length_hides_prompt_length():
    short = pad_to_fixed_tokens(np.ones((1, 16), dtype="<f2"), fixed_tokens=32)
    long_prompt = pad_to_fixed_tokens(np.ones((31, 16), dtype="<f2"), fixed_tokens=32)
    assert short.shape == long_prompt.shape
    assert len(encode_tensor(short)) == len(encode_tensor(long_prompt))


def test_default_fixed_count_is_512():
    assert FIXED_TOKEN_COUNT == 512
    padded = pad_to_fixed_tokens(np.ones((2, 4), dtype="<f2"))
    assert padded.shape == (512, 4)


def test_overlong_prompt_fails_closed():
    with pytest.raises(PromptTooLongError):
        pad_to_fixed_tokens(np.ones((600, 8), dtype="<f2"), fixed_tokens=512)


def test_rank_validation():
    with pytest.raises(Exception):
        pad_to_fixed_tokens(np.ones((8,), dtype="<f2"), fixed_tokens=16)
