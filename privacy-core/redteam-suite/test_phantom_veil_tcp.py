import hashlib
import threading
import time

import numpy as np
import pytest

zeon_core = pytest.importorskip("zeon_core")

from test_live_tcp_mitm import MitmProxy
from zeon_client.errors import ZeonError
from zeon_client.modalities import ModalityCodec
from zeon_client.modes import HaystackChannel, ModeB3Channel
from zeon_client.secret_sharing import float_to_ring, ring_to_float
from zeon_client.transport import SocketTransport, ZeonCoreChannel
from zeon_client.zeonp import MSG_TYPES, SHAPED_WIRE_LEN
from zeon_worker.mode_b3 import ModeB3PartyEvaluator, ZeonPPeerLink, evaluate_plain, stub_block_weights
from zeon_worker.mode_haystack import HaystackBatchEvaluator
from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer
from zeonp_test_helpers import job_contexts, make_identity, make_party, make_peer_pair, peer_job_contexts, start_worker_server, stop_worker_server

MANIFEST = b"phantom-veil-live-manifest"
INDEPENDENT = [
    {"provider_id": "party-a", "operator_id": "operator-a", "parent_id": "parent-a", "jurisdiction": "DE", "hypervisor_operator": "hv-a"},
    {"provider_id": "party-b", "operator_id": "operator-b", "parent_id": "parent-b", "jurisdiction": "FR", "hypervisor_operator": "hv-b"},
]


def _transform2(tensor, dtype, flags):
    return (np.asarray(tensor, dtype=np.float32) * np.float32(2.0)).astype("<f2"), "f16", flags


class CountingTransport(SocketTransport):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.bytes_sent = 0
        self.bytes_received = 0

    def request(self, payload):
        response = super().request(payload)
        self.bytes_sent += len(payload)
        self.bytes_received += len(response)
        return response

    def send_only(self, payload):
        self.bytes_sent += len(payload)
        return super().send_only(payload)

    def recv_only(self):
        response = super().recv_only()
        self.bytes_received += len(response)
        return response


def _start_server(config, worker_instance, job_context_json):
    server = ZeonPWorkerServer("127.0.0.1", 0, config, worker_instance=worker_instance, job_context_json=job_context_json)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread


def _setup_mode_b3(tamper_party=None, tamper_kind=None, batch=8, d_model=8, d_ff=16, blocks=1, seed=5):
    weights = stub_block_weights(d_model, d_ff, blocks, seed=seed)
    client_identity = make_identity()
    worker0_identity = make_identity()
    worker1_identity = make_identity()
    client_a = make_party("client", "client-1", "server1", "worker-1", worker0_identity, client_identity)
    worker0 = make_party("worker", "worker-1", "client", "client-1", client_identity, worker0_identity)
    worker1 = make_party("worker", "worker-2", "client", "client-1", client_identity, worker1_identity)
    client_b = make_party("client", "client-1", "server1", "worker-2", worker1_identity, client_identity)
    peer_job0, peer_job1, _peer_base = peer_job_contexts("MODE_B3", MANIFEST)
    s0_peer, s1_peer = make_peer_pair("MODE_B3")
    job_client, job_worker, _base = job_contexts("MODE_B3", MANIFEST)
    eval1 = ModeB3PartyEvaluator(
        weights,
        party_id=1,
        tamper_output=(tamper_party == 1 and tamper_kind == "output"),
        tamper_mac=(tamper_party == 1 and tamper_kind == "mac"),
    )
    config1 = ZeonPWorkerConfig(mode="MODE_B3", evaluator=eval1, peer_worker_instance=s1_peer, peer_job_context_json=peer_job1)
    server1, thread1 = _start_server(config1, worker1, job_worker)
    assert server1.peer_bound_address is not None
    peer_host, peer_port = server1.peer_bound_address
    peer_link = ZeonPPeerLink(s0_peer, peer_job0, peer_host, peer_port)
    eval0 = ModeB3PartyEvaluator(
        weights,
        party_id=0,
        peer_link=peer_link,
        tamper_output=(tamper_party == 0 and tamper_kind == "output"),
        tamper_mac=(tamper_party == 0 and tamper_kind == "mac"),
    )
    config0 = ZeonPWorkerConfig(mode="MODE_B3", evaluator=eval0)
    server0, thread0 = _start_server(config0, worker0, job_worker)
    transport_a = CountingTransport("127.0.0.1", server0.bound_address[1], timeout=60, endpoint_id="party-1")
    transport_b = CountingTransport("127.0.0.1", server1.bound_address[1], timeout=60, endpoint_id="party-2")
    channel_a = ZeonCoreChannel(client_a, job_client, transport_a, endpoint_id="party-1", mode="MODE_B3", provider_manifests=INDEPENDENT)
    channel_b = ZeonCoreChannel(client_b, job_client, transport_b, endpoint_id="party-2", mode="MODE_B3", provider_manifests=INDEPENDENT)
    mode_b3 = ModeB3Channel(channel_a, channel_b, provider_manifests=INDEPENDENT, blocks=blocks, d_ff=d_ff, module=zeon_core)
    mode_b3.bind_job(MANIFEST)
    return {
        "weights": weights,
        "server0": server0,
        "thread0": thread0,
        "server1": server1,
        "thread1": thread1,
        "channel_a": channel_a,
        "channel_b": channel_b,
        "mode_b3": mode_b3,
        "transport_a": transport_a,
        "transport_b": transport_b,
        "peer_link": peer_link,
        "eval0": eval0,
        "eval1": eval1,
    }


def _teardown_mode_b3(env):
    env["channel_a"].close()
    env["channel_b"].close()
    env["peer_link"].close()
    stop_worker_server(env["server0"], env["thread0"])
    stop_worker_server(env["server1"], env["thread1"])


def test_haystack32_live_tcp_obliviousness():
    evaluator = HaystackBatchEvaluator(step_fn=lambda slot: (slot.astype(np.float32) * np.float32(2.0)).astype("<f2"))
    server, thread, client, job_client = start_worker_server("HAYSTACK", manifest=MANIFEST, evaluator=evaluator)
    channel = ZeonCoreChannel(client, job_client, SocketTransport("127.0.0.1", server.bound_address[1], timeout=30, endpoint_id="haystack-live"), endpoint_id="haystack-live", mode="HAYSTACK")
    haystack = HaystackChannel(channel, decoys=32, module=zeon_core)
    haystack.bind_job(MANIFEST)
    try:
        rng = np.random.default_rng(123)
        real = (rng.standard_normal((4, 4)).astype(np.float32) * np.float32(0.5)).astype("<f2")
        out = haystack.exchange(real)
        expected = (real.astype(np.float32) * np.float32(2.0)).astype("<f2")
        np.testing.assert_array_equal(np.asarray(out, dtype=np.float32), expected.astype(np.float32))
        assert evaluator.captured_batches
        batch = evaluator.captured_batches[0]
        assert batch.shape == (32, 4, 4)
        norms = np.array([float(np.linalg.norm(slot.astype(np.float64))) for slot in batch])
        assert float(norms.max() - norms.min()) / float(norms.mean()) < 0.05
        matches = [index for index in range(32) if np.array_equal((batch[index].astype(np.float32) * np.float32(2.0)).astype("<f2"), np.asarray(out, dtype="<f2"))]
        assert len(matches) == 1
        real_slot = matches[0]
        means = np.array([float(slot.astype(np.float64).mean()) for slot in batch])
        stds = np.array([float(slot.astype(np.float64).std()) for slot in batch])

        def _zscore(values):
            return abs(float(values[real_slot] - values.mean())) / (float(values.std()) + 1e-12)

        assert _zscore(norms) < 3.0
        assert _zscore(means) < 3.0
        assert _zscore(stds) < 3.0
        assert int(np.argmax(norms)) != real_slot or int(np.argmin(norms)) != real_slot
    finally:
        channel.close()
        stop_worker_server(server, thread)


def test_modality_blind_traffic_classifier_live_tcp():
    codec = ModalityCodec(latent_shape=(4, 4, 4), module=zeon_core)
    samples = {
        "text": b"a lighthouse at dawn over calm water",
        "audio": bytes(range(256)) * 8,
        "image": b"\x89PNG\r\n\x1a\n" + bytes(4096),
        "video": b"\x00\x00\x00\x18ftypmp42" + bytes(8192),
    }
    typed_types = {MSG_TYPES["TENSOR_CONDITION"], MSG_TYPES["TENSOR_LATENT"], MSG_TYPES["JOB_MANIFEST"], MSG_TYPES["MANIFEST_ACK"], MSG_TYPES["CHAFF"]}
    features: dict[str, tuple] = {}
    for modality, sample in samples.items():
        server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform2, shaping_tick_ms=5)
        proxy = MitmProxy(server.bound_address[1])
        proxy.start()
        channel = ZeonCoreChannel(client, job_client, SocketTransport("127.0.0.1", proxy.port, timeout=30, endpoint_id="shaped-client"), endpoint_id="shaped-client", mode="A", shaping_tick_ms=5)
        try:
            ack = channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
            import json as _json

            assert _json.loads(ack.decode())["accepted"] is True
            blob = codec.encode(modality, sample)
            response = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], blob, expected_type=MSG_TYPES["TENSOR_LATENT"])
            assert len(response) > 96
            session = channel.establish()
            stamps = [time.monotonic()]
            for _ in range(3):
                time.sleep(0.005)
                frame = None
                for _attempt in range(20):
                    frame = session.pump_tick()
                    if frame is not None:
                        break
                    time.sleep(0.002)
                assert frame is not None
                resp = channel.transport.request(bytes(frame))
                if resp:
                    session.inbound(bytes(resp))
                stamps.append(time.monotonic())
            gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
            assert float(np.median(gaps)) >= 0.003
            c2s = [frame for direction, frame in proxy.captured if direction == "c2s" and len(frame) >= 6 and frame[5] in typed_types]
            s2c = [frame for direction, frame in proxy.captured if direction == "s2c" and len(frame) >= 6 and frame[5] in typed_types]
            sizes = [len(frame) for frame in c2s + s2c]
            assert sizes
            assert set(sizes) == {SHAPED_WIRE_LEN}
            assert float(np.var(np.array(sizes, dtype=np.float64))) == 0.0
            features[modality] = (tuple(sorted(set(sizes))), float(np.var(np.array(sizes, dtype=np.float64))))
        finally:
            channel.close()
            proxy.stop()
            stop_worker_server(server, thread)
            proxy.join(timeout=5)
    assert len(set(features.values())) == 1
    predicted = next(iter(features))
    correct = sum(1 for modality, feature in features.items() if modality == predicted and feature == features[predicted])
    accuracy = correct / len(features)
    assert accuracy <= 0.5


def test_mode_b3_live_two_server_peer_tcp_exact_and_traffic():
    env = _setup_mode_b3(batch=8, d_model=8, d_ff=16, blocks=1, seed=5)
    try:
        rng = np.random.default_rng(7)
        conditioning = (rng.standard_normal((8, 8)).astype(np.float32) * np.float32(0.25)).astype("<f2")
        out = env["mode_b3"].exchange(conditioning)
        ring_values = float_to_ring(conditioning.astype(np.float64))
        expected_ring = evaluate_plain([[int(v) for v in row] for row in ring_values.astype(object).tolist()], env["weights"])
        expected = ring_to_float(np.array(expected_ring, dtype=object).astype("<u8"))
        np.testing.assert_array_equal(np.asarray(out, dtype=np.float64), expected.astype(np.float64))
        total_bytes = env["transport_a"].bytes_sent + env["transport_a"].bytes_received + env["transport_b"].bytes_sent + env["transport_b"].bytes_received
        assert total_bytes < 5_000_000
        assert hashlib.sha512(MANIFEST).hexdigest()
    finally:
        _teardown_mode_b3(env)


def test_mode_b3_live_spdz_tamper_aborts():
    for party, kind in ((0, "output"), (1, "mac")):
        env = _setup_mode_b3(tamper_party=party, tamper_kind=kind, batch=2, d_model=4, d_ff=8, blocks=1, seed=9)
        try:
            conditioning = np.array([[1.0, -2.0, 0.5, 3.0], [0.25, 1.5, -1.0, 2.0]], dtype="<f2")
            with pytest.raises(ZeonError) as excinfo:
                env["mode_b3"].exchange(conditioning)
            assert "SPDZ_MAC_FAIL" in str(excinfo.value)
            assert getattr(excinfo.value, "code", None) == 0x101E
        finally:
            _teardown_mode_b3(env)
