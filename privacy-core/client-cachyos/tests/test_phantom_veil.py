import struct

import numpy as np
import pytest

from zeon_client.errors import ZeonError
from zeon_client.modes import HaystackChannel, ModeB3Channel, route_channel
from zeon_client.phantom_veil import extract_real, pack_haystack, slot_norms
from zeon_client.secret_sharing import (
    combine_ring,
    float_to_ring,
    generate_alpha,
    generate_beaver_triples,
    mode_b3_triple_count,
    ring_split_value,
    ring_to_float,
    split_ring,
    verify_spdz,
)


def test_haystack_pack_norm_matched_and_extracts_real():
    rng = np.random.default_rng(42)
    real = (rng.standard_normal((4, 4, 4)).astype(np.float32) * 0.5).astype("<f2")
    for total in (8, 16, 32):
        packed = pack_haystack(real, n_trajectories=total)
        assert packed.batch.shape == (total, 4, 4, 4)
        norms = slot_norms(packed.batch)
        real_norm = float(np.linalg.norm(real.astype(np.float64)))
        for value in norms:
            assert abs(value - real_norm) / real_norm < 0.02
        slot = struct.unpack("<Q", packed.real_slot.as_bytes())[0]
        assert 0 <= slot < total
        extracted = extract_real(packed.batch, packed.real_slot)
        packed.real_slot.wipe()
        np.testing.assert_array_equal(extracted, real)
        assert np.all(packed.batch == 0)


def test_haystack_rejects_out_of_range_and_zero():
    real = np.ones((2, 2), dtype="<f2")
    with pytest.raises(ZeonError):
        pack_haystack(real, n_trajectories=7)
    with pytest.raises(ZeonError):
        pack_haystack(real, n_trajectories=33)
    with pytest.raises(ZeonError):
        pack_haystack(np.zeros((2, 2), dtype="<f2"), n_trajectories=8)
    with pytest.raises(ZeonError):
        HaystackChannel(object(), decoys=4)


def test_haystack_slot_uses_rust_secret_handle(backend):
    real = np.full((2, 3), 0.25, dtype="<f2")
    packed = pack_haystack(real, n_trajectories=8, module=backend.module)
    assert isinstance(packed.real_slot, backend.module.SecretHandle)
    extracted = extract_real(packed.batch, packed.real_slot)
    np.testing.assert_array_equal(extracted, real)
    packed.real_slot.wipe()
    assert packed.real_slot.is_wiped()


def test_ring_split_combine_and_fixed_point_roundtrip():
    values = np.array([[0, 1, 2**64 - 1], [123456789, 2**63, 42]], dtype=object)
    share0, share1 = split_ring(values.astype("<u8"))
    combined = combine_ring(share0, share1)
    np.testing.assert_array_equal(combined.astype(object), np.mod(values, 1 << 64).astype("<u8").astype(object))
    original = np.array([[1.0, -2.5], [0.25, 3.0]], dtype="<f2")
    restored = ring_to_float(combine_ring(*split_ring(float_to_ring(original.astype(np.float64)))))
    np.testing.assert_array_equal(restored.astype(np.float64), original.astype(np.float64))


def test_spdz_alpha_triples_and_verify_with_rust(backend):
    module = backend.module
    alpha, handle = generate_alpha(module)
    assert alpha & 1 == 1
    z = np.array([[1, 2**64 - 1], [7, 9]], dtype=object)
    z0, z1 = split_ring(z.astype("<u8"))
    gamma = np.mod(z.astype(object) * alpha, 1 << 64).astype("<u8")
    g0, g1 = split_ring(gamma)
    assert verify_spdz(alpha, handle, module, z0, z1, g0, g1)
    bad = np.array(g1, copy=True)
    bad_flat = bad.ravel()
    bad_flat[0] = int(bad_flat[0]) ^ 1
    assert not verify_spdz(alpha, handle, module, z0, z1, g0, bad)
    triples0, triples1 = generate_beaver_triples(4, alpha)
    for t0, t1 in zip(triples0, triples1):
        a = (t0[0] + t1[0]) % (1 << 64)
        b = (t0[1] + t1[1]) % (1 << 64)
        c = (t0[2] + t1[2]) % (1 << 64)
        assert (a * b) % (1 << 64) == c
        assert (t0[3] + t1[3]) % (1 << 64) == (alpha * a) % (1 << 64)
    handle.wipe()


def test_mode_b3_triple_count_formula():
    assert mode_b3_triple_count(2, 4, 8, 2) == 220
    assert mode_b3_triple_count(1, 1, 1, 1) == 2 + 2 + 4 + 3 + 2
    with pytest.raises(ZeonError):
        mode_b3_triple_count(0, 4, 8, 1)


def test_router_includes_haystack_and_mode_b3():
    sentinel_h = object()
    sentinel_b3 = object()
    assert route_channel("haystack", haystack=sentinel_h) is sentinel_h
    assert route_channel("mode_b3", mode_b3=sentinel_b3) is sentinel_b3
    assert route_channel("B3", mode_b3=sentinel_b3) is sentinel_b3


def test_mode_b3_rejects_identical_endpoints_and_bad_providers():
    class _Channel:
        def __init__(self, endpoint_id):
            self.endpoint_id = endpoint_id

    with pytest.raises(ZeonError):
        ModeB3Channel(_Channel("same"), _Channel("same"))
    shared = [{"operator_id": "shared", "parent_id": None}, {"operator_id": "shared", "parent_id": None}]
    with pytest.raises(ZeonError):
        ModeB3Channel(_Channel("a"), _Channel("b"), provider_manifests=shared)


def test_ring_split_value_reconstructs():
    for value in (0, 1, 2**64 - 1, 0xDEADBEEF):
        first, second = ring_split_value(value)
        assert (first + second) % (1 << 64) == value % (1 << 64)


def test_cli_haystack_loopback_stub(tmp_path):
    from PIL import Image

    from zeon_client.cli import main

    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text("a blue door\n", encoding="utf-8")
    output = tmp_path / "out.png"
    argv = [
        "run",
        "--mode", "haystack",
        "--decoys", "8",
        "--backend", "stub",
        "--allow-stub-backend",
        "--loopback",
        "--prompt-file", str(prompt_file),
        "--output", str(output),
        "--fixed-tokens", "16",
        "--embedding-dim", "4",
        "--latent-channels", "4",
        "--latent-height", "4",
        "--latent-width", "4",
    ]
    assert main(argv) == 0
    with Image.open(output) as image:
        assert image.mode == "RGBA"


def test_cli_haystack_rejects_decoys_out_of_range(tmp_path):
    from zeon_client.cli import main

    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text("a blue door\n", encoding="utf-8")
    argv = [
        "run",
        "--mode", "haystack",
        "--decoys", "4",
        "--backend", "stub",
        "--allow-stub-backend",
        "--loopback",
        "--prompt-file", str(prompt_file),
        "--output", str(tmp_path / "out.png"),
        "--fixed-tokens", "16",
        "--embedding-dim", "4",
    ]
    assert main(argv) != 0
    assert not (tmp_path / "out.png").exists()


def test_cli_image_modality_haystack_loopback(tmp_path):
    from PIL import Image

    from zeon_client.cli import main

    input_file = tmp_path / "input.bin"
    input_file.write_bytes(bytes(range(256)) * 4)
    output = tmp_path / "out.png"
    argv = [
        "run",
        "--mode", "haystack",
        "--decoys", "16",
        "--modality", "image",
        "--input-file", str(input_file),
        "--backend", "stub",
        "--allow-stub-backend",
        "--loopback",
        "--output", str(output),
        "--latent-channels", "4",
        "--latent-height", "4",
        "--latent-width", "4",
    ]
    assert main(argv) == 0
    with Image.open(output) as image:
        assert image.mode == "RGBA"
