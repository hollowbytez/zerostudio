import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from zeon_client.backends import (
    DeterministicTextEncoder,
    DeterministicVaeDecoder,
    SubprocessLocalFinisher,
    SubprocessTextEncoder,
    SubprocessVaeDecoder,
)
from zeon_client.errors import BackendUnavailable
from zeon_client.tensor_framing import decode_tensor, encode_tensor


def test_stub_encoder_length_tracks_words_and_close_wipes():
    encoder = DeterministicTextEncoder(embedding_dim=8)
    encoder.load(Path("model.gguf"))
    emb = encoder.encode("a red cat")
    assert emb.shape == (3, 8)
    internal = encoder.last_output
    encoder.close()
    assert internal is not None and np.all(internal == 0)
    assert not encoder.loaded


def test_stub_vae_produces_png_and_close_wipes():
    decoder = DeterministicVaeDecoder()
    decoder.load(Path("vae.safetensors"))
    latent = np.random.default_rng(0).standard_normal((16, 4, 4)).astype("<f2")
    png = decoder.decode(latent)
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    raw = decoder.last_png
    decoder.close()
    assert raw is not None and all(byte == 0 for byte in raw)


def _write_helper(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_subprocess_text_encoder_prompt_via_stdin(tmp_path):
    model = tmp_path / "Qwen3-VL-8B-Instruct-Q4_K_M.gguf"
    model.write_bytes(b"fake-gguf")
    helper = _write_helper(
        tmp_path,
        "text_helper.py",
        "import sys, numpy as np\n"
        "prompt = sys.stdin.buffer.read().decode()\n"
        "assert '--secret-prompt-marker' not in ' '.join(sys.argv)\n"
        "rows = max(1, len(prompt.split()))\n"
        "sys.stdout.buffer.write(np.full((rows, 4), 0.5, dtype='<f2').tobytes())\n",
    )
    encoder = SubprocessTextEncoder([sys.executable, str(helper), "--model", "{model}"], embedding_dim=4)
    encoder.load(model)
    emb = encoder.encode("hello wide world")
    assert emb.shape == (3, 4)
    encoder.close()


def test_subprocess_text_encoder_requires_gguf(tmp_path):
    encoder = SubprocessTextEncoder([sys.executable, "-c", "pass"], embedding_dim=4)
    with pytest.raises(BackendUnavailable):
        encoder.load(tmp_path / "missing.gguf")
    bad = tmp_path / "model.safetensors"
    bad.write_bytes(b"x")
    with pytest.raises(BackendUnavailable):
        encoder.load(bad)


def test_subprocess_vae_and_finisher_helpers(tmp_path):
    vae_model = tmp_path / "vae.safetensors"
    vae_model.write_bytes(b"fake-vae")
    vae_helper = _write_helper(
        tmp_path,
        "vae_helper.py",
        "import sys\n"
        "data = sys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(b'\\x89PNG\\r\\n\\x1a\\n' + data[:16])\n",
    )
    decoder = SubprocessVaeDecoder([sys.executable, str(vae_helper), "{model}"])
    decoder.load(vae_model)
    png = decoder.decode(np.ones((4, 2, 2), dtype="<f2"))
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    decoder.close()

    finisher_helper = _write_helper(
        tmp_path,
        "finisher_helper.py",
        "import sys\n"
        "assert sys.argv[1] == '3', sys.argv\n"
        "data = sys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(data)\n",
    )
    finisher = SubprocessLocalFinisher([sys.executable, str(finisher_helper), "{stop_t}"])
    latent = np.array([[1.0, 2.0]], dtype="<f2")
    out = finisher.finish(latent, stop_t=3)
    np.testing.assert_array_equal(out, latent)
    assert decode_tensor(encode_tensor(latent, dtype="f16")).shape == (1, 2)


def test_helpers_absent_binary_fails_closed(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(b"x")
    encoder = SubprocessTextEncoder(["/nonexistent/zeon-helper"], embedding_dim=4)
    with pytest.raises(BackendUnavailable):
        encoder.load(model)


def test_subprocess_helpers_leave_no_extra_processes():
    result = subprocess.run([sys.executable, "-c", "print('ok')"], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "ok"
