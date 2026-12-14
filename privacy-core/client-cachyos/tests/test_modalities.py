import numpy as np
import pytest

from zeon_client.errors import ZeonError
from zeon_client.modalities import MODALITY_MODELS, ModalityCodec, normalize_modality
from zeon_client.zeonp import ztensor_parse


def test_modality_registry_and_aliases():
    assert MODALITY_MODELS["text"] == "Qwen4-35B-A3B"
    assert MODALITY_MODELS["audio"] == "Qwen3-Omni"
    assert MODALITY_MODELS["image"] == "Qwen-Image-2.1"
    assert MODALITY_MODELS["video"] == "Wan 2.2"
    assert normalize_modality("TTS") == "audio"
    assert normalize_modality("asr") == "audio"
    assert normalize_modality("LTX-2.5") == "video"
    with pytest.raises(ZeonError):
        normalize_modality("smell")


def test_all_modalities_serialize_to_identical_ztensor_frames():
    codec = ModalityCodec(latent_shape=(4, 4, 4))
    inputs = {
        "text": b"a red cat on a mat",
        "audio": bytes(range(256)) * 4,
        "image": b"\x89PNG\r\n\x1a\n" + bytes(1024),
        "video": b"\x00\x00\x00\x18ftypmp42" + bytes(2048),
    }
    frames = {name: codec.encode(name, data) for name, data in inputs.items()}
    lengths = {len(frame) for frame in frames.values()}
    assert len(lengths) == 1
    for frame in frames.values():
        info = ztensor_parse(frame)
        assert info["dtype"] == "F16"
        assert info["shape"] == (4, 4, 4)
        assert len(info["data"]) == 128
    assert codec.encode("text", inputs["text"]) == frames["text"]


def test_modality_decode_outputs_and_secret_handle_input(backend):
    module = backend.module
    codec = ModalityCodec(latent_shape=(4, 4, 4), module=module)
    handle = module.SecretHandle(b"hello modality world")
    latent = codec.encode_tensor("text", handle)
    assert latent.shape == (4, 4, 4)
    assert codec.decode("text", latent).startswith(b"text:")
    audio = codec.decode("audio", latent)
    assert audio[:4] == b"RIFF"
    image = codec.decode("image", latent)
    assert image[:8] == b"\x89PNG\r\n\x1a\n"
    video = codec.decode("video", latent)
    assert video[:8] == b"\x89PNG\r\n\x1a\n"
    decoded_handle = codec.decode_handle("image", latent)
    assert len(decoded_handle) > 0
    decoded_handle.wipe()
    assert decoded_handle.is_wiped()


def test_modality_codec_rejects_empty_and_bad_shape():
    codec = ModalityCodec(latent_shape=(2, 2))
    with pytest.raises(ZeonError):
        codec.encode("image", b"")
    with pytest.raises(ZeonError):
        ModalityCodec(latent_shape=(0, 4))
    with pytest.raises(ZeonError):
        codec.encode("hologram", b"data")
    array = codec.encode_tensor("audio", b"\x01\x02\x03")
    assert array.shape == (2, 2)
    assert np.isfinite(array.astype(np.float32)).all()
