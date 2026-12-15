import hashlib
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import numpy as np
import pytest

zeon_core = pytest.importorskip("zeon_core")

from zeon_worker.bootstrap import is_tmpfs, zero_disk_environment
from zeon_worker.client import zeonp_connect
from zeon_worker.mode_a import DiTWorker
from zeon_worker.mode_b import SecretShareLinearEvaluator
from zeon_worker.protocol import DType, Mode, build_frame
from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer, normalize_loopback_host
from zeon_worker.tensor import encode_floats

MANIFEST = b"worker-test-manifest"


def _identity():
    x_seed, m_seed = zeon_core.identity_seeds_generate()
    slh_pk, slh_sk = zeon_core.slh_identity_generate()
    x_pk, m_pk, slh_pk2 = zeon_core.identity_publics_all(x_seed, m_seed, slh_sk)
    assert slh_pk2 == slh_pk
    return {"x_seed": x_seed, "m_seed": m_seed, "slh_sk": slh_sk, "x_pk": x_pk, "m_pk": m_pk, "slh_pk": slh_pk}


def _party(role, node_id, peer_role, peer_id, peer, identity, tee=False):
    password = secrets.token_bytes(32)
    vault = zeon_core.vault_create(password, 1)
    entries = []
    for alg, secret in (("x25519-static-seed", identity["x_seed"]), ("mldsa87-seed", identity["m_seed"]), ("slh-dsa-shake256s-secret", identity["slh_sk"])):
        entries.append(json.loads(bytes(zeon_core.vault_wrap_entry(password, vault, alg, "main", secret)).decode()))
    tee_hash = hashlib.sha512(b"worker-test-tee").hexdigest() if tee else None
    cfg = {
        "role": role,
        "node_id": node_id,
        "own_provider_manifest_sha512": "07" * 64,
        "own_tee_policy_sha512": tee_hash if role in ("worker", "server1") else None,
        "peer": {
            "peer_id": peer_id,
            "role": peer_role,
            "x25519_static_pk": bytes(peer["x_pk"]).hex(),
            "mldsa87_pk": bytes(peer["m_pk"]).hex(),
            "slh_dsa_pk": bytes(peer["slh_pk"]).hex(),
            "provider_manifest_sha512": "07" * 64,
            "tee_policy_sha512": tee_hash,
            "allowed_modes": ["A", "B", "C"],
        },
        "identity_entries": entries,
    }
    cls = zeon_core.Client if role in ("client", "server0") else zeon_core.Worker
    obj = cls(json.dumps(cfg).encode())
    obj.unlock_vault(password, vault)
    return obj


def _pair(mode="A"):
    tee = mode == "C"
    client_identity = _identity()
    worker_identity = _identity()
    worker_peer_role = "server1" if mode == "B" else "worker"
    client = _party("client", "client-1", worker_peer_role, "worker-1", worker_identity, client_identity, tee=tee)
    worker = _party("worker", "worker-1", "client", "client-1", client_identity, worker_identity, tee=tee)
    job_client = {"job_id": "33" * 16, "mode": mode, "manifest_sha512": hashlib.sha512(MANIFEST).hexdigest()}
    job_worker = dict(job_client)
    if mode == "B":
        job_worker["role"] = "server1"
        job_worker["channel"] = "client_worker"
    return client, worker, json.dumps(job_client).encode(), json.dumps(job_worker).encode()


def _start_server(mode="A", **config_kwargs):
    client, worker, job_client, job_worker = _pair(mode)
    config = ZeonPWorkerConfig(mode=mode, **config_kwargs)
    server = ZeonPWorkerServer("127.0.0.1", 0, config, worker_instance=worker, job_context_json=job_worker)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread, client, job_client


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _tensor_blob(dtype_code, shape, data, flags=1):
    return bytes(zeon_core.ztensor_build(dtype_code, list(shape), bytes(data), flags))


def _roundtrip_tensor(connection, msg_type, expected, dtype_code, shape, data, flags=1):
    response = connection.request_payload(msg_type, _tensor_blob(dtype_code, shape, data, flags), expected_type=expected)
    info = zeon_core.ztensor_parse(response)
    return info, bytes(response[96:])


def test_normalize_loopback_host():
    assert normalize_loopback_host("localhost") == "127.0.0.1"
    assert normalize_loopback_host("127.0.0.1") == "127.0.0.1"
    for bad in ("0.0.0.0", "::", "::1", "127.0.0.2", "192.168.1.10", "example.com", ""):
        with pytest.raises(ValueError):
            normalize_loopback_host(bad)


def test_server_rejects_non_loopback_bind():
    with pytest.raises(ValueError):
        ZeonPWorkerServer("0.0.0.0", 0, ZeonPWorkerConfig(mode="A"), worker_instance=object(), job_context_json=b"{}")


def test_socket_mode_a_roundtrip():
    server, thread, client, job_client = _start_server("A")
    try:
        port = server.bound_address[1]
        connection = zeonp_connect("127.0.0.1", port, client, job_client, mode="A")
        try:
            ack = connection.request_payload(0x10, MANIFEST, expected_type=0x11)
            assert hashlib.sha512(MANIFEST).hexdigest() in ack.decode()
            data = struct.pack("<2e", 1.0, 2.0)
            info, out = _roundtrip_tensor(connection, 0x12, 0x21, 1, (2,), data)
            assert info.dtype == 1 and tuple(info.shape) == (2,)
            values = np.frombuffer(out, dtype="<f2").astype(np.float64)
            assert values == pytest.approx([1.0, 2.0], abs=1e-2)
            assert data not in _tensor_blob(1, (2,), out)
        finally:
            connection.close()
    finally:
        _stop_server(server, thread)


def test_socket_mode_b_roundtrip():
    evaluator = SecretShareLinearEvaluator([[1, 1]], bias=[5], party_id=0)
    server, thread, client, job_client = _start_server("B", evaluator=evaluator)
    try:
        port = server.bound_address[1]
        connection = zeonp_connect("127.0.0.1", port, client, job_client, mode="B")
        try:
            connection.request_payload(0x10, MANIFEST, expected_type=0x11)
            data = struct.pack("<2Q", 10, 20)
            info, out = _roundtrip_tensor(connection, 0x12, 0x50, 4, (2,), data, flags=1 | 2)
            assert info.dtype == 4 and tuple(info.shape) == (1,)
            assert struct.unpack("<Q", out)[0] == 35
        finally:
            connection.close()
    finally:
        _stop_server(server, thread)


def test_socket_mode_c_roundtrip_releases_job_key():
    sink: list = []
    server, thread, client, job_client = _start_server(
        "C",
        attestation_evidence=b"evidence-bytes",
        job_key_sink=sink,
        dit_worker=DiTWorker(),
    )
    try:
        port = server.bound_address[1]
        connection = zeonp_connect("127.0.0.1", port, client, job_client, mode="C", attestation_gate=lambda evidence: True)
        try:
            connection.request_payload(0x10, MANIFEST, expected_type=0x11)
            data = struct.pack("<2e", 3.0, 4.0)
            info, out = _roundtrip_tensor(connection, 0x12, 0x50, 1, (2,), data)
            assert info.dtype == 1
            assert sink and sink[0] is not None and len(sink[0]) == 32
        finally:
            connection.close()
    finally:
        _stop_server(server, thread)


def test_plaintext_zwn1_rejected_by_zeonp_server():
    server, thread, client, job_client = _start_server("A")
    try:
        port = server.bound_address[1]
        payload = encode_floats([1.0, 2.0], DType.FLOAT16)
        frame = build_frame(mode=Mode.A, dtype=DType.FLOAT16, shape=(2,), payload=payload, t_start=0, t_end=1)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.settimeout(3)
            conn.sendall(struct.pack("<Q", len(frame)) + frame)
            received = b""
            try:
                received = conn.recv(4096)
            except OSError:
                received = b""
            assert payload not in received
            assert not received.startswith(b"ZWN1")
            assert len(received) <= 8
    finally:
        _stop_server(server, thread)


def test_malformed_socket_frame_does_not_kill_server():
    server, thread, client, job_client = _start_server("A")
    try:
        port = server.bound_address[1]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(struct.pack("<Q", 10) + b"not-a-frame!")
            conn.settimeout(2)
            try:
                conn.recv(64)
            except OSError:
                pass
        connection = zeonp_connect("127.0.0.1", port, client, job_client, mode="A")
        try:
            connection.request_payload(0x10, MANIFEST, expected_type=0x11)
            data = struct.pack("<e", 8.0)
            info, out = _roundtrip_tensor(connection, 0x12, 0x21, 1, (1,), data)
            assert float(np.frombuffer(out, dtype="<f2")[0]) == pytest.approx(8.0, abs=1e-2)
        finally:
            connection.close()
    finally:
        _stop_server(server, thread)


def test_zero_disk_environment_values(tmp_path):
    runtime = tmp_path / "runtime"
    env = zero_disk_environment(runtime)
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["PYTHONHISTFILE"] == "/dev/null"
    assert env["HISTFILE"] == "/dev/null"
    for key in ("TMPDIR", "CUDA_CACHE_PATH", "TORCH_HOME", "XDG_CACHE_HOME"):
        assert env[key].startswith(str(runtime))


def test_is_tmpfs_logic():
    class FakeStat:
        f_type = 0x01021994

    class FakeOther:
        f_type = 0xEF53

    assert is_tmpfs("/dev/shm", statvfs_fn=lambda p: FakeStat()) is True
    assert is_tmpfs("/dev/shm", statvfs_fn=lambda p: FakeOther()) is False

    def missing(_path):
        raise OSError("nope")

    assert is_tmpfs("/dev/shm", statvfs_fn=missing) is False


def test_bootstrap_subprocess_zero_disk_and_no_core(tmp_path):
    src = Path(__file__).resolve().parents[1] / "src"
    monitored_home = tmp_path / "home"
    monitored_home.mkdir()
    script = (
        "import resource, os, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from zeon_worker.bootstrap import harden_process\n"
        "from zeon_worker.mode_a import DiTWorker\n"
        "from zeon_worker.protocol import DType\n"
        "from zeon_worker.tensor import encode_floats\n"
        "runtime = harden_process('/dev/shm', runtime_name='zeon-test-' + str(os.getpid()))\n"
        "assert os.getcwd() == str(runtime)\n"
        "assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)\n"
        "assert os.environ['PYTHONDONTWRITEBYTECODE'] == '1'\n"
        "assert os.environ['HISTFILE'] == '/dev/null'\n"
        "assert os.environ['PYTHONHISTFILE'] == '/dev/null'\n"
        "assert os.environ['TMPDIR'].startswith('/dev/shm/')\n"
        "out = DiTWorker().run(encode_floats([1.0], DType.FLOAT16), DType.FLOAT16, (1,), 0, 1)\n"
        "assert len(out) == 2\n"
        "print(runtime)\n"
    )
    env = dict(os.environ)
    env["HOME"] = str(monitored_home)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-B", "-c", script, str(src)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert list(monitored_home.iterdir()) == []
    stray = [p for p in tmp_path.rglob("*") if p.is_file() and p.parent != tmp_path]
    assert stray == []
    shutil_runtime = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    if shutil_runtime.startswith("/dev/shm/zeon-test-"):
        subprocess.run(["rm", "-rf", shutil_runtime], timeout=10, check=False)
