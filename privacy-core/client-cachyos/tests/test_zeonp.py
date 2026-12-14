import hashlib
import json

import numpy as np
import pytest

from zeon_client.errors import ZeonError
from zeon_client.tensor_framing import encode_tensor
from zeon_client.zeonp import (
    ERROR_CODES,
    assert_providers_independent,
    build_job_manifest,
    build_step_commit,
    crc32c,
    derive_attest_nonce,
    f64_bits,
    manifest_sha512,
    step_t_bits,
    t_bits_at,
)


def test_crc32c_contract_known_answer():
    header = bytes.fromhex(
        "5a454f4e01120100"
        "50010000"
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"
        "0100000000000000"
        "00000000"
        "00"
        "000000"
    )
    assert len(header) == 60
    assert crc32c(header) == 0xE7E55122


def test_t_schedule_bits_decrease():
    schedule = step_t_bits(4)
    assert schedule[0] == "3ff0000000000000"
    assert schedule[-1] == "0000000000000000"
    values = [int(item, 16) for item in schedule]
    assert values == sorted(values, reverse=True)
    assert t_bits_at(2, 4) == f64_bits(0.5)
    with pytest.raises(ZeonError):
        step_t_bits(0)


def _manifest(**overrides):
    values = {
        "job_id": bytes(range(16)),
        "mode": "A",
        "image_width": 1024,
        "image_height": 1024,
        "steps": 4,
        "client_id": "client",
        "worker_id": "worker",
        "worker2_id": None,
        "operator_hashes": [],
        "tee_policy_sha512": None,
        "tensor_roles": [{"role": "condition", "dtype": 1, "shape": [16, 8], "data_sha256": "00" * 32}],
        "seed": b"seed-bytes",
    }
    values.update(overrides)
    return build_job_manifest(**values)


def test_manifest_shape_and_seed_commitment():
    raw = _manifest()
    parsed = json.loads(raw)
    assert parsed["protocol"] == "ZEONP1/1" and parsed["suite"] == 1
    assert parsed["job_id"] == bytes(range(16)).hex()
    assert parsed["step_t_bits"] == step_t_bits(4)
    expected_seed = hashlib.sha256(b"seed-bytes" + bytes(range(16))).hexdigest()
    assert parsed["seed_commitment_sha256"] == expected_seed
    assert manifest_sha512(raw) == hashlib.sha512(raw).hexdigest()


def test_manifest_rejects_bad_image_and_mode_requirements():
    with pytest.raises(ZeonError):
        _manifest(image_width=1000)
    with pytest.raises(ZeonError):
        _manifest(mode="B")
    with pytest.raises(ZeonError):
        _manifest(mode="C")


def test_provider_independence_rules():
    assert_providers_independent([{"operator_id": "a", "parent_id": None}, {"operator_id": "b", "parent_id": "p2"}])
    with pytest.raises(ZeonError):
        assert_providers_independent([{"operator_id": "same", "parent_id": None}, {"operator_id": "same", "parent_id": None}])
    with pytest.raises(ZeonError):
        assert_providers_independent([{"operator_id": "a", "parent_id": "parent"}, {"operator_id": "b", "parent_id": "parent"}])


def test_step_commit_binds_latent_hash():
    blob = encode_tensor(np.ones((2, 2), dtype="<f2"), dtype="f16")
    parsed = json.loads(build_step_commit(0, t_bits_at(1, 4), blob, 1))
    assert parsed["t_end_bits"] == t_bits_at(1, 4)
    assert parsed["latent_sha256"] == hashlib.sha256(blob[96:]).hexdigest()


def test_attest_nonce_derivation_matches_contract():
    expected = hashlib.sha512(b"ZEONP1 attest" + b"h" * 64 + b"j" * 16).digest()[:32]
    assert derive_attest_nonce(b"h" * 64, b"j" * 16) == expected


def test_error_codes_spot_check():
    assert ERROR_CODES["ATTESTATION_REJECT"] == 0x1012
    assert ERROR_CODES["PROVIDER_NOT_INDEPENDENT"] == 0x3002
    assert ERROR_CODES["AEAD_AUTH_FAIL"] == 0x1008
