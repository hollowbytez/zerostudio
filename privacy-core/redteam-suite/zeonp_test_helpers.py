import hashlib
import json
import secrets
import threading

import zeon_core

STRONG_PASSWORD = b"R7x!K2mN9vP4wqZ8!sT5dG3y"


def make_identity() -> dict:
    x_seed, m_seed = zeon_core.identity_seeds_generate()
    slh_pk, slh_sk = zeon_core.slh_identity_generate()
    x_pk, m_pk, slh_pk2 = zeon_core.identity_publics_all(x_seed, m_seed, slh_sk)
    assert slh_pk2 == slh_pk
    return {"x_seed": x_seed, "m_seed": m_seed, "slh_sk": slh_sk, "x_pk": x_pk, "m_pk": m_pk, "slh_pk": slh_pk}


def build_node_config(role, node_id, peer_role, peer_id, peer, identity, tee=False, password=None):
    pw = password or secrets.token_bytes(32)
    vault = zeon_core.vault_create(pw, 1)
    entries = []
    for alg, secret in (("x25519-static-seed", identity["x_seed"]), ("mldsa87-seed", identity["m_seed"]), ("slh-dsa-shake256s-secret", identity["slh_sk"])):
        entries.append(json.loads(bytes(zeon_core.vault_wrap_entry(pw, vault, alg, "main", secret)).decode()))
    tee_hash = hashlib.sha512(b"redteam-tee-policy").hexdigest() if tee else None
    cfg = {
        "role": role,
        "node_id": node_id,
        "own_provider_manifest_sha512": hashlib.sha512(b"redteam-provider").hexdigest(),
        "own_tee_policy_sha512": tee_hash if role in ("worker", "server1") else None,
        "peer": {
            "peer_id": peer_id,
            "role": peer_role,
            "x25519_static_pk": bytes(peer["x_pk"]).hex(),
            "mldsa87_pk": bytes(peer["m_pk"]).hex(),
            "slh_dsa_pk": bytes(peer["slh_pk"]).hex(),
            "provider_manifest_sha512": hashlib.sha512(b"redteam-provider").hexdigest(),
            "tee_policy_sha512": tee_hash,
            "allowed_modes": ["A", "B", "C", "HAYSTACK", "MODE_B3"],
        },
        "identity_entries": entries,
    }
    return cfg, vault, pw


def make_party(role, node_id, peer_role, peer_id, peer, identity, tee=False):
    cfg, vault, pw = build_node_config(role, node_id, peer_role, peer_id, peer, identity, tee=tee)
    cls = zeon_core.Client if role in ("client", "server0") else zeon_core.Worker
    obj = cls(json.dumps(cfg).encode())
    obj.unlock_vault(pw, vault)
    return obj


def job_contexts(mode="A", manifest=b"rt-manifest", job_id_hex="22" * 16):
    base = {"job_id": job_id_hex, "mode": mode, "manifest_sha512": hashlib.sha512(manifest).hexdigest()}
    client_job = dict(base)
    worker_job = dict(base)
    if mode in ("B", "MODE_B3", "B3"):
        worker_job["role"] = "server1"
        worker_job["channel"] = "client_worker"
    return json.dumps(client_job).encode(), json.dumps(worker_job).encode(), base


def peer_job_contexts(mode="MODE_B3", manifest=b"rt-manifest", job_id_hex="22" * 16):
    base = {"job_id": job_id_hex, "mode": mode, "manifest_sha512": hashlib.sha512(manifest).hexdigest()}
    job0 = dict(base)
    job0["role"] = "server0"
    job0["channel"] = "server_server"
    job1 = dict(base)
    job1["role"] = "server1"
    job1["channel"] = "server_server"
    return json.dumps(job0).encode(), json.dumps(job1).encode(), base


def make_peer_pair(mode="MODE_B3"):
    s0_identity = make_identity()
    s1_identity = make_identity()
    s0 = make_party("server0", "server-0", "server1", "server-1", s1_identity, s0_identity)
    s1 = make_party("server1", "server-1", "server0", "server-0", s0_identity, s1_identity)
    return s0, s1


def make_pair(mode="A"):
    tee = mode == "C"
    client_identity = make_identity()
    worker_identity = make_identity()
    worker_peer_role = "server1" if mode in ("B", "MODE_B3", "B3") else "worker"
    client = make_party("client", "client-1", worker_peer_role, "worker-1", worker_identity, client_identity, tee=tee)
    worker = make_party("worker", "worker-1", "client", "client-1", client_identity, worker_identity, tee=tee)
    return client, worker


def start_worker_server(mode="A", *, manifest=b"rt-manifest", chaff_every=0, transform=None, evaluator=None, provider=None, evidence=b"", job_key_sink=None, dit_worker=None, shaping_tick_ms=0, peer_worker_instance=None, peer_job_context_json=b""):
    from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer

    client, worker = make_pair(mode)
    _job_client, job_worker, _base = job_contexts(mode, manifest)
    config = ZeonPWorkerConfig(
        mode=mode,
        transform=transform,
        evaluator=evaluator,
        provider=provider,
        dit_worker=dit_worker,
        chaff_every=chaff_every,
        attestation_evidence=evidence,
        job_key_sink=job_key_sink,
        peer_worker_instance=peer_worker_instance,
        peer_job_context_json=peer_job_context_json,
        shaping_tick_ms=shaping_tick_ms,
    )
    server = ZeonPWorkerServer("127.0.0.1", 0, config, worker_instance=worker, job_context_json=job_worker)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread, client, _job_client


def stop_worker_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def tensor_blob(dtype_code, shape, data, flags=1):
    return bytes(zeon_core.ztensor_build(dtype_code, list(shape), bytes(data), flags))


def parse_wire_frames(stream: bytes):
    frames = []
    offset = 0
    while offset + 8 <= len(stream):
        (size,) = __import__("struct").unpack_from("<Q", stream, offset)
        offset += 8
        frame = stream[offset:offset + size]
        if len(frame) < size:
            break
        offset += size
        if len(frame) >= 6:
            frames.append((frame[5], size, frame))
    return frames
