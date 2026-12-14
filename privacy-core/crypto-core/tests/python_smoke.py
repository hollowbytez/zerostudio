import hashlib
import json

import zeon_core
from zeon_core import ZeonError


def expect_code(fn, code, label):
    try:
        fn()
    except ZeonError as e:
        assert e.code == code, f"{label}: code {e.code:#x} != {code:#x}"
        assert isinstance(e.msg, str)
        return
    raise AssertionError(f"expected ZeonError {code:#x}: {label}")


def make_node(password, role, node_id, peer_id, peer_role):
    x_seed, m_seed = zeon_core.identity_seeds_generate()
    assert len(x_seed) == 32 and len(m_seed) == 32
    slh_pk, slh_sk = zeon_core.slh_identity_generate()
    assert len(slh_pk) == 64 and len(slh_sk) == 128
    vault = zeon_core.vault_create(password, 1)
    assert len(vault) == 120 and vault[:4] == b"ZVLT" and vault[4] == 2
    entries = [
        json.loads(zeon_core.vault_wrap_entry(password, vault, "x25519-static-seed", "main", x_seed)),
        json.loads(zeon_core.vault_wrap_entry(password, vault, "mldsa87-seed", "main", m_seed)),
        json.loads(zeon_core.vault_wrap_entry(password, vault, "slh-dsa-shake256s-secret", "main", slh_sk)),
    ]
    x_pk, m_pk, slh_pk2 = zeon_core.identity_publics_all(x_seed, m_seed, slh_sk)
    assert slh_pk2 == slh_pk
    return {
        "vault": vault,
        "password": password,
        "x_pk": x_pk,
        "m_pk": m_pk,
        "s_pk": slh_pk,
        "config": {
            "role": role,
            "node_id": node_id,
            "own_provider_manifest_sha512": hashlib.sha512(b"provider-manifest").hexdigest(),
            "own_tee_policy_sha512": None,
            "peer": {
                "peer_id": peer_id,
                "role": peer_role,
                "x25519_static_pk": "",
                "mldsa87_pk": "",
                "slh_dsa_pk": "",
                "provider_manifest_sha512": hashlib.sha512(b"provider-manifest").hexdigest(),
                "tee_policy_sha512": None,
                "allowed_modes": ["A", "B", "C"],
            },
            "identity_entries": entries,
        },
    }


def pump(src, dst):
    while True:
        frame = src.next_outgoing()
        if frame is None:
            return
        dst.inbound(frame)


def main():
    alice = make_node(b"Tr7!wqZ9mK2pX8vLxQ4!z", "client", "client-1", "worker-1", "worker")
    bob = make_node(b"Kw3#zR8mN2vX9pL5!qA7w", "worker", "worker-1", "client-1", "client")
    alice["config"]["peer"]["x25519_static_pk"] = bob["x_pk"].hex()
    alice["config"]["peer"]["mldsa87_pk"] = bob["m_pk"].hex()
    alice["config"]["peer"]["slh_dsa_pk"] = bob["s_pk"].hex()
    bob["config"]["peer"]["x25519_static_pk"] = alice["x_pk"].hex()
    bob["config"]["peer"]["mldsa87_pk"] = alice["m_pk"].hex()
    bob["config"]["peer"]["slh_dsa_pk"] = alice["s_pk"].hex()

    client = zeon_core.Client(json.dumps(alice["config"]).encode())
    worker = zeon_core.Worker(json.dumps(bob["config"]).encode())

    expect_code(
        lambda: client.unlock_vault(b"wrong", alice["vault"]),
        0x1019,
        "wrong vault password",
    )
    client.unlock_vault(alice["password"], alice["vault"])
    worker.unlock_vault(bob["password"], bob["vault"])

    class Provider:
        def dit_segment(self, manifest, condition, latent_in, seg_index):
            return (b"latent-out", b"commit-out")

        def verify_attestation(self, evidence, policy, attest_nonce):
            return True

    client.set_provider(Provider())
    assert client.has_provider()

    manifest = b"manifest-bytes"
    job = json.dumps(
        {
            "job_id": "01" * 16,
            "mode": "A",
            "manifest_sha512": hashlib.sha512(manifest).hexdigest(),
        }
    ).encode()
    cs = client.client_session(job)
    ws = worker.worker_session(job)
    assert cs.state() == "COOKIE_SENT"
    assert ws.state() == "INIT"
    for _ in range(8):
        pump(cs, ws)
        pump(ws, cs)
    assert cs.provider_dit_segment(b"m", b"c", b"l", 3) == (b"latent-out", b"commit-out")
    assert cs.state() == "ESTABLISHED"
    assert ws.state() == "ESTABLISHED"

    frame = cs.seal(0x10, manifest)
    ws.inbound(frame)
    assert ws.next_inbound() == (0x10, manifest)

    small = cs.seal(0x12, b"x" * 252)
    assert len(small) == 352
    msg_type, payload = ws.open(small)
    assert (msg_type, payload) == (0x12, b"x" * 252)

    key_a = cs.export_key(b"label")
    key_b = ws.export_key(b"label")
    assert len(key_a) == 32 and key_a == key_b

    frame = cs.seal(0x12, b"tensor-data")
    ws.inbound(frame)
    assert ws.next_inbound() == (0x12, b"tensor-data")
    expect_code(lambda: ws.inbound(frame), 0x1006, "replay")

    blob = zeon_core.ztensor_build(2, [2, 2], b"\x00" * 8, 1)
    info = zeon_core.ztensor_parse(blob)
    assert info.dtype == 2
    assert list(info.shape) == [2, 2]
    assert info.flags == 1
    assert len(info.sha256) == 32

    derived = zeon_core.argon2id_derive(b"pw", b"0123456789abcdef", 65536, 3, 4)
    assert len(derived) == 32
    expect_code(
        lambda: zeon_core.argon2id_derive(b"pw", b"short", 65536, 3, 4),
        0x1018,
        "short salt",
    )
    expect_code(lambda: zeon_core.vault_create(b"pw", 9), 0x1018, "bad profile")
    expect_code(lambda: zeon_core.vault_create(b"hunter2", 1), 0x101A, "weak passphrase")
    handle = zeon_core.SecretHandle(b"handle-secret-material")
    assert len(handle) == 22 and not handle.is_wiped()
    handle.wipe()
    assert handle.is_wiped() and len(handle) == 0 and handle.as_bytes() == b""
    indep_a = {"provider_id": "a", "operator_id": "google", "parent_id": None, "jurisdiction": "US", "hypervisor_operator": "gcp"}
    indep_b = {"provider_id": "b", "operator_id": "google", "parent_id": None, "jurisdiction": "US", "hypervisor_operator": "gcp"}
    expect_code(
        lambda: zeon_core.check_provider_independence(json.dumps(indep_a).encode(), json.dumps(indep_b).encode()),
        0x3002,
        "kaggle colab independence",
    )

    client.lock_vault()
    expect_code(lambda: client.client_session(job), 0x100C, "locked vault")

    print("zeon_core python smoke ok")


if __name__ == "__main__":
    main()
