import hashlib
import time

import numpy as np
import pytest

from zeon_client.attestation import AttestationPolicy, AttestationVerifier, HmacSignatureVerifier, QuoteBundle, StubAttestationSource, contract_attest_nonce
from zeon_client.errors import AttestationError
from zeon_client.modes import ModeCChannel
from zeon_client.transport import make_loopback_pair
from zeon_client.zeonp import MSG_TYPES

MEASUREMENT = hashlib.sha256(b"cpu-measurement").hexdigest()
GPU_MEASUREMENT = hashlib.sha256(b"gpu-measurement").hexdigest()
STUB_KEY = hashlib.sha256(b"test-attestation-key").digest()


def _policy(**overrides):
    values = {"expected_measurement_hex": MEASUREMENT, "expected_gpu_measurement_hex": GPU_MEASUREMENT, "min_security_version": 2, "max_age_seconds": 300}
    values.update(overrides)
    return AttestationPolicy(**values)


def _good_quote(nonce: bytes, **overrides):
    signer = HmacSignatureVerifier(STUB_KEY)
    quote = QuoteBundle(
        gpu_quote=b"gpu-quote-bytes",
        cpu_tee="tdx",
        cpu_quote=b"cpu-quote-bytes",
        measurement_hex=MEASUREMENT,
        gpu_measurement_hex=GPU_MEASUREMENT,
        nonce_hex=nonce.hex(),
        issued_at_unix=time.time(),
        security_version=3,
        debug=False,
        signature=b"",
        signer_key_id="test-root",
    )
    for name, value in overrides.items():
        setattr(quote, name, value)
    quote.signature = signer.sign(quote.payload_bytes())
    return quote


def _verifier():
    return AttestationVerifier(_policy(), signature_verifier=HmacSignatureVerifier(STUB_KEY))


def test_valid_quote_passes():
    _verifier().verify(_good_quote(b"\x01" * 32), b"\x01" * 32)


@pytest.mark.parametrize(
    "overrides,reason",
    [
        ({"cpu_tee": "sgx"}, "unsupported-cpu-tee"),
        ({"debug": True}, "debug-quote"),
        ({"measurement_hex": "00" * 32}, "measurement-mismatch"),
        ({"gpu_measurement_hex": "00" * 32}, "gpu-measurement-mismatch"),
        ({"security_version": 1}, "security-version-too-low"),
        ({"gpu_quote": b""}, "missing-quote"),
    ],
)
def test_each_bad_field_rejected(overrides, reason):
    nonce = b"\x02" * 32
    quote = _good_quote(nonce, **overrides)
    with pytest.raises(AttestationError) as excinfo:
        _verifier().verify(quote, nonce)
    assert excinfo.value.reason == reason


def test_nonce_mismatch_rejected():
    quote = _good_quote(b"\x03" * 32)
    with pytest.raises(AttestationError) as excinfo:
        _verifier().verify(quote, b"\x04" * 32)
    assert excinfo.value.reason == "nonce-mismatch"


def test_contract_nonce_derivation():
    expected = hashlib.sha512(b"ZEONP1 attest" + b"h" * 64 + b"j" * 16).digest()[:32]
    assert contract_attest_nonce(b"h" * 64, b"j" * 16) == expected


def test_stale_quote_rejected():
    nonce = b"\x05" * 32
    quote = _good_quote(nonce, issued_at_unix=time.time() - 3600)
    with pytest.raises(AttestationError) as excinfo:
        _verifier().verify(quote, nonce)
    assert excinfo.value.reason == "stale-quote"


def test_bad_signature_rejected():
    nonce = b"\x06" * 32
    quote = _good_quote(nonce)
    quote.signature = b"\x00" * 32
    with pytest.raises(AttestationError) as excinfo:
        _verifier().verify(quote, nonce)
    assert excinfo.value.reason == "bad-signature"


def test_missing_signature_verifier_fails_closed():
    verifier = AttestationVerifier(_policy(), signature_verifier=None)
    with pytest.raises(AttestationError) as excinfo:
        verifier.verify(_good_quote(b"\x07" * 32), b"\x07" * 32)
    assert excinfo.value.reason == "no-signature-verifier"


def test_mode_c_happy_path_only_after_verification(backend):
    calls = {"factory": 0}
    servers = []
    signer = HmacSignatureVerifier(STUB_KEY)
    source = StubAttestationSource(signer, MEASUREMENT, GPU_MEASUREMENT, security_version=2)
    verifier = AttestationVerifier(_policy(), signature_verifier=signer)

    def factory():
        calls["factory"] += 1
        channel, server = make_loopback_pair(backend, lambda tensor: np.full((4, 2, 2), 1.0, dtype="<f2"), "mode-c-server", response_msg_type=MSG_TYPES["RESULT_LATENT"])
        servers.append(server)
        return channel

    channel = ModeCChannel(factory, source, verifier)
    out = channel.exchange(np.ones((2, 4), dtype="<f2"))
    assert out.shape == (4, 2, 2)
    assert calls["factory"] == 1
    channel.close()
    for server in servers:
        server.close()


def test_mode_c_aborts_before_channel_creation_on_bad_attestation():
    calls = {"factory": 0}

    class BadSource:
        def fetch(self, nonce):
            return _good_quote(nonce, measurement_hex="00" * 32)

    def factory():
        calls["factory"] += 1
        raise AssertionError("channel factory must not run before attestation passes")

    channel = ModeCChannel(factory, BadSource(), _verifier())
    with pytest.raises(AttestationError) as excinfo:
        channel.exchange(np.ones((2, 4), dtype="<f2"))
    assert excinfo.value.reason == "measurement-mismatch"
    assert calls["factory"] == 0
    assert channel._channel is None
