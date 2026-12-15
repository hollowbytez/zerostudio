import hashlib
import json
import os
import socket
import threading
from array import array
from pathlib import Path

import numpy as np
import pytest

zeon_core = pytest.importorskip("zeon_core", reason="crypto-core PyO3 module not built in this workspace")


def _identity():
    x_seed, m_seed = zeon_core.identity_seeds_generate()
    slh_pk, slh_sk = zeon_core.slh_identity_generate()
    x_pk, m_pk, slh_pk2 = zeon_core.identity_publics_all(x_seed, m_seed, slh_sk)
    assert slh_pk2 == slh_pk
    return {"x_seed": x_seed, "m_seed": m_seed, "slh_sk": slh_sk, "x_pk": x_pk, "m_pk": m_pk, "slh_pk": slh_pk}


def _party(role, node_id, peer_role, peer_id, peer, identity, tee=False):
    pw = b"R7x!K2mN9vP4wqZ8!sT5dG3y"
    vault = zeon_core.vault_create(pw, 1)
    entries = []
    for alg, secret in (("x25519-static-seed", identity["x_seed"]), ("mldsa87-seed", identity["m_seed"]), ("slh-dsa-shake256s-secret", identity["slh_sk"])):
        entries.append(json.loads(bytes(zeon_core.vault_wrap_entry(pw, vault, alg, "main", secret)).decode()))
    tee_hash = ("03" * 64) if tee else None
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
    obj.unlock_vault(pw, vault)
    return obj


def _pair(mode="A"):
    client_identity = _identity()
    worker_identity = _identity()
    tee = mode == "C"
    client = _party("client", "client-1", "worker", "worker-1", worker_identity, client_identity, tee=tee)
    worker = _party("worker", "worker-1", "client", "client-1", client_identity, worker_identity, tee=tee)
    return client, worker


def _job(mode="A"):
    return json.dumps({"job_id": "22" * 16, "mode": mode, "manifest_sha512": hashlib.sha512(b"rt-manifest").hexdigest()}).encode()


def _pump(src, dst):
    progressed = False
    while True:
        frame = src.next_outgoing()
        if frame is None:
            return progressed
        dst.inbound(frame)
        progressed = True


def _establish(client, worker, mode="A", evidence=None):
    sb = worker.worker_session(_job(mode))
    if evidence is not None:
        sb.set_attestation_evidence(evidence)
    sc = client.client_session(_job(mode))
    for _ in range(64):
        progressed = _pump(sc, sb)
        progressed = _pump(sb, sc) or progressed
        if mode == "C" and sc.state() == "ATTEST_WAIT" and sc.pending_attestation() is not None:
            sc.attest_ok(hashlib.sha512(sc.pending_attestation()).hexdigest())
            progressed = True
        if sc.state() == "ESTABLISHED" and sb.state() == "ESTABLISHED":
            break
        if not progressed:
            break
    return sc, sb


def test_zeonp_wire_no_plaintext_bucket_padding_and_replay():
    client, worker = _pair("A")
    sc, sb = _establish(client, worker, "A")
    marker = b"SECRET-PROMPT-MARKER-redteam-12345"
    payload = b"ZTEN" + marker + b"A" * 100
    frame = sc.seal(0x12, payload)
    assert marker not in frame
    assert sb.open(frame)[1] == payload
    short = sc.seal(0x12, b"s")
    long_same_bucket = sc.seal(0x12, b"x" * 200)
    assert len(short) == len(long_same_bucket) == 352
    sb.open(short)
    sb.open(long_same_bucket)
    once = sc.seal(0x12, b"once")
    assert sb.open(once)[1] == b"once"
    with pytest.raises(Exception):
        sb.open(once)


def test_mode_c_zero_attestation_hash_rejected():
    client, worker = _pair("C")
    sb = worker.worker_session(_job("C"))
    sc = client.client_session(_job("C"))
    _pump(sc, sb)
    _pump(sb, sc)
    _pump(sc, sb)
    hello_s = sb.next_outgoing()
    assert hello_s is not None
    with pytest.raises(Exception):
        sc.inbound(hello_s)


def test_fallback_removed_and_missing_core_fails_closed(monkeypatch):
    import zeon_client.crypto_iface as iface
    import zeon_client.transport as transport
    from zeon_client.crypto_iface import load_crypto_backend
    from zeon_client.errors import CryptoCoreUnavailable

    assert not hasattr(iface, "_fallback_core")
    assert not hasattr(transport, "FallbackSecureChannel")

    def no_module(name):
        raise ImportError(name)

    monkeypatch.setattr("importlib.import_module", no_module)
    with pytest.raises(CryptoCoreUnavailable):
        load_crypto_backend(explicit="/nonexistent-zeon-crypto-path")


def test_secret_handle_from_fd_wipes_without_python_str_copy():
    import gc as _gc
    import os as _os

    marker = zeon_core.SecretHandle(b"").as_bytes()  # touch API surface
    del marker
    token = _os.urandom(24)
    read_fd, write_fd = _os.pipe()
    _os.write(write_fd, token)
    _os.close(write_fd)
    handle = zeon_core.SecretHandle.from_fd(read_fd, 4096)
    _os.close(read_fd)
    assert len(handle) == len(token)
    text = token.hex()
    handle.wipe()
    assert handle.is_wiped()
    assert len(handle) == 0

    def count_str_copies(needle: str) -> int:
        _gc.collect()
        return sum(1 for obj in _gc.get_objects() if isinstance(obj, str) and obj is not needle and needle in obj)

    assert count_str_copies(text) == 0
    assert text.encode() not in handle.as_bytes()
    del handle
    _gc.collect()


def test_shm_symlink_runtime_refused(tmp_path):
    from zeon_worker.bootstrap import cleanup_runtime_dir, harden_process

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "secret.txt").write_text("VICTIM-DATA")
    name = f"zeon-redteam-{os.getpid()}"
    link = Path("/dev/shm") / name
    if link.is_symlink() or link.exists():
        link.unlink()
    link.symlink_to(victim)
    try:
        with pytest.raises(RuntimeError):
            harden_process("/dev/shm", runtime_name=name)
        with pytest.raises(RuntimeError):
            cleanup_runtime_dir(link)
        assert (victim / "secret.txt").exists()
    finally:
        if link.is_symlink():
            link.unlink()


def test_flow_matching_exact_velocity_recovers_x0():
    rng = np.random.default_rng(20261214)
    x0 = np.clip(rng.standard_normal((64, 64)) * 0.5 + 0.5, 0, 1)

    def psnr(a, b):
        mse = float(np.mean((a - b) ** 2))
        return 999.0 if mse == 0 else 10 * np.log10(1.0 / mse)

    for t in (0.25, 0.5, 0.8):
        eps = rng.standard_normal(x0.shape)
        zt = (1 - t) * x0 + t * eps
        velocity = eps - x0
        recovered = np.clip(zt - t * velocity, 0, 1)
        assert psnr(x0, recovered) > 60.0
        assert psnr(x0, np.clip(zt, 0, 1)) < 20.0


def test_worker_zwn1_frame_gets_no_plaintext_response():
    import struct as _struct

    from zeon_worker.protocol import DType, Mode, build_frame
    from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer
    from zeon_worker.tensor import encode_floats

    client, worker = _pair("A")
    server = ZeonPWorkerServer("127.0.0.1", 0, ZeonPWorkerConfig(mode="A"), worker_instance=worker, job_context_json=_job("A"))
    host, port = server.bound_address
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        payload = encode_floats(array("f", [1.2345, -2.5, 3.75, 42.0]), DType.FLOAT16)
        frame = build_frame(mode=Mode.A, dtype=DType.FLOAT16, shape=(2, 2), payload=payload, t_start=0, t_end=1)
        with socket.create_connection((host, port), timeout=5) as conn:
            conn.settimeout(3)
            conn.sendall(_struct.pack("<Q", len(frame)) + frame)
            received = b""
            try:
                received = conn.recv(8192)
            except OSError:
                received = b""
            assert bytes(payload) not in received
            assert b"ZWN1" not in received
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_mode_b_client_share_now_accepted_by_worker_evaluator():
    import struct as _struct

    from zeon_client.secret_sharing import float_to_field, split_additive_field
    from zeon_client.tensor_framing import encode_tensor
    from zeon_client.zeonp import FIELD_P, ztensor_parse
    from zeon_worker.mode_b import SecretShareLinearEvaluator
    from zeon_worker.protocol import DType

    conditioning = np.array([[1.0, 2.0]], dtype="<f2")
    share0, _share1 = split_additive_field(float_to_field(np.asarray(conditioning, dtype=np.float64)))
    blob = encode_tensor(share0, dtype="i64", flags=1 | 2)
    wire_data = ztensor_parse(blob)["data"]
    evaluator = SecretShareLinearEvaluator([[1, 2]], bias=[7], party_id=0)
    out, shape = evaluator.evaluate_share(bytearray(wire_data), DType.INT64, (1, 2))
    assert shape == (1, 1)
    vals = _struct.unpack("<Q", bytes(out))
    expected = (int(share0[0, 0]) * 1 + int(share0[0, 1]) * 2 + 7) % FIELD_P
    assert vals[0] == expected
