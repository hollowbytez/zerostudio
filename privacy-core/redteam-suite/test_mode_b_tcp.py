import json
import struct

import numpy as np
import pytest

zeon_core = pytest.importorskip("zeon_core")

from zeon_client.modes import ModeBChannel
from zeon_client.secret_sharing import field_to_float, float_to_field
from zeon_client.transport import SocketTransport, ZeonCoreChannel
from zeon_client.zeonp import FIELD_P
from zeon_worker.mode_b import SecretShareLinearEvaluator
from zeonp_test_helpers import job_contexts, make_identity, make_party, stop_worker_server

MANIFEST = b"mode-b-tcp-manifest"
WEIGHT = [[2, FIELD_P - 1], [0, 3], [1, 1]]
BIAS = [10, 20, 30]
MANIFESTS = [
    {"provider_id": "kaggle", "operator_id": "google", "parent_id": None, "jurisdiction": "US", "hypervisor_operator": "gcp"},
    {"provider_id": "colab", "operator_id": "google", "parent_id": None, "jurisdiction": "US", "hypervisor_operator": "gcp"},
]
INDEPENDENT = [
    {"provider_id": "party-a", "operator_id": "operator-a", "parent_id": "parent-a", "jurisdiction": "DE", "hypervisor_operator": "hv-a"},
    {"provider_id": "party-b", "operator_id": "operator-b", "parent_id": "parent-b", "jurisdiction": "FR", "hypervisor_operator": "hv-b"},
]


class RecordingEvaluator(SecretShareLinearEvaluator):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.captured: list[bytes] = []

    def evaluate_i64_bytes(self, data, shape):
        self.captured.append(bytes(data))
        return super().evaluate_i64_bytes(data, shape)


def test_mode_b_two_server_tcp_exact_field_reconstruction():
    import threading

    from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer

    eval0 = RecordingEvaluator(WEIGHT, bias=BIAS, party_id=0)
    eval1 = RecordingEvaluator(WEIGHT, party_id=1)
    client_identity = make_identity()
    worker0_identity = make_identity()
    worker1_identity = make_identity()
    client = make_party("client", "client-1", "server1", "worker-1", worker0_identity, client_identity)
    worker0 = make_party("worker", "worker-1", "client", "client-1", client_identity, worker0_identity)
    worker1 = make_party("worker", "worker-2", "client", "client-1", client_identity, worker1_identity)
    job_client, job_worker, _base = job_contexts("B", MANIFEST)
    server0 = ZeonPWorkerServer("127.0.0.1", 0, ZeonPWorkerConfig(mode="B", evaluator=eval0), worker_instance=worker0, job_context_json=job_worker)
    server1 = ZeonPWorkerServer("127.0.0.1", 0, ZeonPWorkerConfig(mode="B", evaluator=eval1), worker_instance=worker1, job_context_json=job_worker)
    thread0 = threading.Thread(target=server0.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread1 = threading.Thread(target=server1.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread0.start()
    thread1.start()
    try:
        channel_a = ZeonCoreChannel(
            client,
            job_client,
            SocketTransport("127.0.0.1", server0.bound_address[1], timeout=20, endpoint_id="party-1"),
            endpoint_id="party-1",
            mode="B",
            provider_manifests=INDEPENDENT,
        )
        client_b = make_party("client", "client-1", "server1", "worker-2", worker1_identity, client_identity)
        channel_b = ZeonCoreChannel(
            client_b,
            job_client,
            SocketTransport("127.0.0.1", server1.bound_address[1], timeout=20, endpoint_id="party-2"),
            endpoint_id="party-2",
            mode="B",
            provider_manifests=INDEPENDENT,
        )
        mode_b = ModeBChannel(channel_a, channel_b, provider_manifests=INDEPENDENT)
        conditioning = np.array([[1.0, 2.0], [3.0, 4.0]], dtype="<f2")
        out = mode_b.exchange(conditioning)
        field_values = float_to_field(np.asarray(conditioning, dtype=np.float64))
        weight_obj = np.array(WEIGHT, dtype=object)
        expected_field = (field_values.astype(object) @ weight_obj.T + np.array(BIAS, dtype=object)) % FIELD_P
        expected = field_to_float(expected_field.astype("<u8"))
        np.testing.assert_array_equal(out.astype(np.float64), expected.astype(np.float64))
        assert eval0.captured and eval1.captured
        field_bytes = field_values.astype("<u8").tobytes()
        assert eval0.captured[0] != field_bytes
        assert eval1.captured[0] != field_bytes
        share0_vals = list(struct.unpack("<4Q", eval0.captured[0]))
        share1_vals = list(struct.unpack("<4Q", eval1.captured[0]))
        combined = [(a + b) % FIELD_P for a, b in zip(share0_vals, share1_vals)]
        assert combined == [int(v) for v in field_values.ravel().tolist()]
        channel_a.close()
        channel_b.close()
    finally:
        stop_worker_server(server0, thread0)
        stop_worker_server(server1, thread1)


def test_kaggle_colab_manifest_pairing_rejected_by_rust_and_cli(tmp_path, capsys):
    manifest_a = tmp_path / "kaggle.json"
    manifest_b = tmp_path / "colab.json"
    manifest_a.write_text(json.dumps(MANIFESTS[0]))
    manifest_b.write_text(json.dumps(MANIFESTS[1]))
    with pytest.raises(Exception) as excinfo:
        zeon_core.check_provider_independence(manifest_a.read_bytes(), manifest_b.read_bytes())
    assert getattr(excinfo.value, "code", None) == 0x3002

    from zeon_client.cli import main

    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text("a red cat")
    argv = [
        "run",
        "--mode", "b",
        "--backend", "stub",
        "--allow-stub-backend",
        "--prompt-file", str(prompt_file),
        "--output", str(tmp_path / "out.png"),
        "--endpoint-a", "127.0.0.1:1",
        "--endpoint-b", "127.0.0.1:1",
        "--provider-manifest-a", str(manifest_a),
        "--provider-manifest-b", str(manifest_b),
        "--fixed-tokens", "4",
        "--embedding-dim", "4",
    ]
    assert main(argv) != 0
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "PROVIDER_NOT_INDEPENDENT" in combined
    assert not (tmp_path / "out.png").exists()
