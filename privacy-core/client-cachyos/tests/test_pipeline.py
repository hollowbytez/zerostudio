import numpy as np
import pytest
from PIL import Image

from zeon_client.backends import DeterministicTextEncoder, DeterministicVaeDecoder, StubLocalFinisher
from zeon_client.errors import BackendError
from zeon_client.memory import StageLedger
from zeon_client.modes import ModeAChannel, ModeAConfig
from zeon_client.pipeline import PipelineConfig, SequentialPipeline
from zeon_client.transport import make_loopback_pair
from zeon_client.zeonp import MSG_TYPES


def _make_pipeline(backend, ledger, fixed_tokens=16, embedding_dim=8, text_encoder=None):
    def transform(conditioning):
        return np.full((4, 4, 4), 0.25, dtype="<f2")

    channel, server = make_loopback_pair(backend, transform, "fake", response_msg_type=MSG_TYPES["TENSOR_LATENT"])
    encoder = text_encoder or DeterministicTextEncoder(embedding_dim=embedding_dim)
    mode_channel = ModeAChannel(channel, ModeAConfig(early_stop_index=0, total_steps=20), StubLocalFinisher())
    pipeline = SequentialPipeline(
        encoder,
        DeterministicVaeDecoder(),
        mode_channel,
        config=PipelineConfig(fixed_tokens=fixed_tokens, text_model="model.gguf", vae_model="vae.safetensors", mode="A"),
        ledger=ledger,
    )
    return pipeline, encoder, channel, server


def test_sequential_stage_order_and_cleanup(backend, ledger, tmp_path):
    pipeline, encoder, channel, server = _make_pipeline(backend, ledger)
    decoder = pipeline.vae_decoder
    output = tmp_path / "out.png"
    result = pipeline.run("a cat in the rain", output)
    events = ledger.events
    assert events.index(("exit", "text_encoder")) < events.index(("enter", "vae_decoder"))
    ledger.assert_idle()
    assert not encoder.loaded
    assert not decoder.loaded
    assert result.fixed_tokens == 16
    assert result.embedding_dim == 8
    assert result.latent_shape == (4, 4, 4)
    assert len(result.manifest_sha512) == 128
    with Image.open(output) as image:
        assert image.mode == "RGBA"
        assert image.size == (32, 32)
    channel.close()
    server.close()


def test_encoder_internal_buffer_zeroized_after_run(backend, ledger, tmp_path):
    encoder = DeterministicTextEncoder(embedding_dim=8)
    pipeline, _, channel, server = _make_pipeline(backend, ledger, text_encoder=encoder)
    captured = {}
    original_encode = encoder.encode

    def capturing(prompt):
        result = original_encode(prompt)
        captured["array"] = result
        captured["ref"] = encoder.last_output
        return result

    encoder.encode = capturing
    pipeline.run("hello world", tmp_path / "out.png")
    assert np.all(captured["array"] == 0)
    assert np.all(captured["ref"] == 0)
    assert encoder.last_output is None
    channel.close()
    server.close()


def test_different_prompt_lengths_produce_same_wire_shape(tmp_path):
    shapes = []
    wire_sizes = []

    class RecordingChannel:
        def exchange(self, conditioning):
            shapes.append(conditioning.shape)
            wire_sizes.append(conditioning.nbytes)
            return np.full((4, 4, 4), 0.1, dtype="<f2")

    for prompt in ("short", "a much longer prompt with several more words in it"):
        ledger = StageLedger()
        pipeline = SequentialPipeline(
            DeterministicTextEncoder(embedding_dim=8),
            DeterministicVaeDecoder(),
            RecordingChannel(),
            config=PipelineConfig(fixed_tokens=16, text_model="m.gguf", vae_model="v.safetensors", mode="A"),
            ledger=ledger,
        )
        pipeline.run(prompt, tmp_path / f"out-{len(prompt)}.png")
    assert shapes[0] == shapes[1] == (16, 8)
    assert wire_sizes[0] == wire_sizes[1]


def test_failure_in_encoder_still_releases_stage(backend, ledger, tmp_path):
    class FailingEncoder(DeterministicTextEncoder):
        def encode(self, prompt):
            raise BackendError("boom")

    pipeline, encoder, channel, server = _make_pipeline(backend, ledger, text_encoder=FailingEncoder(embedding_dim=8))
    with pytest.raises(BackendError):
        pipeline.run("hello", tmp_path / "out.png")
    ledger.assert_idle()
    assert not encoder.loaded
    assert ("enter", "vae_decoder") not in ledger.events
    assert not (tmp_path / "out.png").exists()
    channel.close()
    server.close()


def test_failure_in_transport_wipes_and_releases(ledger, tmp_path):
    class FailingChannel:
        def exchange(self, conditioning):
            raise BackendError("transport down")

    encoder = DeterministicTextEncoder(embedding_dim=8)
    pipeline = SequentialPipeline(
        encoder,
        DeterministicVaeDecoder(),
        FailingChannel(),
        config=PipelineConfig(fixed_tokens=8, text_model="m.gguf", vae_model="v.safetensors", mode="A"),
        ledger=ledger,
    )
    with pytest.raises(BackendError):
        pipeline.run("hello world", tmp_path / "out.png")
    ledger.assert_idle()
    assert ("enter", "vae_decoder") not in ledger.events
