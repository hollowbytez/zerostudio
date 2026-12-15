import struct

import numpy as np
import pytest

from zeon_worker.mode_b3 import DirectPeerLink, ModeB3PartyEvaluator, evaluate_plain, limb_matmul_row, mode_b3_triple_count, stub_block_weights
from zeon_worker.mode_haystack import HaystackBatchEvaluator

RING = 1 << 64


def _client_sharing():
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "client-cachyos" / "src"))
    from zeon_client.secret_sharing import build_modeb3_bundle, float_to_ring, generate_beaver_triples, ring_split_value, split_ring

    return build_modeb3_bundle, float_to_ring, generate_beaver_triples, ring_split_value, split_ring


def _run_b3(weights, x_values, alpha=0x123456789ABCDEF | 1):
    build_modeb3_bundle, float_to_ring, generate_beaver_triples, ring_split_value, split_ring = _client_sharing()
    x = np.array(x_values, dtype="<f2")
    ring_values = float_to_ring(x.astype(np.float64))
    expected = evaluate_plain([[int(v) for v in row] for row in ring_values.astype(object).tolist()], weights)
    x0, x1 = split_ring(ring_values)
    gamma_values = np.mod(ring_values.astype(object) * alpha, RING).astype("<u8")
    g0, g1 = split_ring(gamma_values)
    a0, a1 = ring_split_value(alpha)
    batch, d_model = int(x.shape[0]), int(x.shape[1])
    d_ff = weights[0].wup.__len__()
    count = mode_b3_triple_count(batch, d_model, d_ff, len(weights))
    triples0, triples1 = generate_beaver_triples(count, alpha)
    bundle0 = build_modeb3_bundle((batch, d_model), x0, g0, a0, triples0, len(weights), d_ff)
    bundle1 = build_modeb3_bundle((batch, d_model), x1, g1, a1, triples1, len(weights), d_ff)
    eval0 = ModeB3PartyEvaluator(weights, party_id=0)
    eval1 = ModeB3PartyEvaluator(weights, party_id=1)
    eval1.initialize(bundle1)
    eval1.start_responder()
    eval0.initialize(bundle0)
    z0, g0_out = eval0.run_driver(DirectPeerLink(eval1))
    z1, g1_out = eval1.wait_result()
    combined = [[(z0[r][c] + z1[r][c]) % RING for c in range(d_model)] for r in range(batch)]
    gamma = [[(g0_out[r][c] + g1_out[r][c]) % RING for c in range(d_model)] for r in range(batch)]
    return combined, gamma, expected, alpha


def test_limb_matmul_exact_wraparound():
    assert limb_matmul_row([RING - 1, 2], [2, 3]) == ((RING - 1) * 2 + 6) % RING
    weights = [RING - 1, 0xFFFF, 3, 0x100000001]
    inputs = [0xFFFFFFFFFFFFFFFF, 2, 0, 7]
    expected = sum((w * x) % RING for w, x in zip(weights, inputs)) % RING
    assert limb_matmul_row(weights, inputs) == expected


def test_mode_b3_in_process_exact_and_mac():
    weights = stub_block_weights(4, 8, 2, seed=11)
    combined, gamma, expected, alpha = _run_b3(weights, [[1.0, -2.0, 0.5, 3.0], [0.25, 1.5, -1.0, 2.0]])
    assert combined == expected
    for r in range(2):
        for c in range(4):
            assert gamma[r][c] == (alpha * combined[r][c]) % RING


def test_mode_b3_triple_count_matches_program():
    assert mode_b3_triple_count(2, 4, 8, 2) == 220
    assert mode_b3_triple_count(3, 5, 10, 1) == 2 * 9 * 5 + 2 * 9 + 4 * 3 * 5 + 9 + 2 * 3 * 10


def test_haystack_batch_evaluator_preserves_shape_and_scrubs():
    evaluator = HaystackBatchEvaluator(step_fn=lambda slot: (slot * np.float32(2.0)).astype("<f2"))
    batch = np.arange(8 * 2 * 2, dtype="<f2").reshape(8, 2, 2)
    original = np.array(batch, copy=True)
    out, dtype_name, flags = evaluator.evaluate_batch(batch, "f16", 1)
    assert out.shape == (8, 2, 2)
    assert dtype_name == "f16"
    np.testing.assert_array_equal(out, (original.astype(np.float32) * np.float32(2.0)).astype("<f2"))
    assert np.all(batch == 0)
    assert len(evaluator.captured_batches) == 1
    np.testing.assert_array_equal(evaluator.captured_batches[0], original)


def test_haystack_batch_rejects_bad_counts():
    evaluator = HaystackBatchEvaluator()
    with pytest.raises(ValueError):
        evaluator.evaluate_batch(np.zeros((7, 2), dtype="<f2"), "f16", 1)
    with pytest.raises(ValueError):
        evaluator.evaluate_batch(np.zeros((33, 2), dtype="<f2"), "f16", 1)
    with pytest.raises(ValueError):
        evaluator.evaluate_batch(np.zeros((8,), dtype="<f2"), "f16", 1)


def test_mode_b3_bundle_rejects_wrong_triple_count():
    build_modeb3_bundle, float_to_ring, generate_beaver_triples, ring_split_value, split_ring = _client_sharing()
    weights = stub_block_weights(4, 8, 1, seed=5)
    x = np.array([[1.0, 2.0, 3.0, 4.0]], dtype="<f2")
    ring_values = float_to_ring(x.astype(np.float64))
    x0, _x1 = split_ring(ring_values)
    g0, _g1 = split_ring(ring_values)
    a0, _a1 = ring_split_value(7)
    triples0, _triples1 = generate_beaver_triples(3, 7)
    bundle = build_modeb3_bundle((1, 4), x0, g0, a0, triples0, 1, 8)
    evaluator = ModeB3PartyEvaluator(weights, party_id=0)
    with pytest.raises(ValueError):
        evaluator.initialize(bundle)


def test_limb_matmul_matches_rust_when_available():
    zeon_core = pytest.importorskip("zeon_core")
    weights = [RING - 1, 12345, 0xDEADBEEF]
    inputs = [999, RING - 2, 3]
    rust_out = zeon_core.limb_ring_matmul(struct.pack("<3Q", *weights), struct.pack("<3Q", *inputs), 1, 3)
    (rust_value,) = struct.unpack("<Q", rust_out)
    assert rust_value == limb_matmul_row(weights, inputs)
