from array import array
import struct

import pytest

from zeon_worker.mode_a import DiTWorker, validate_range
from zeon_worker.mode_b import SecretShareLinearEvaluator
from zeon_worker.mode_c import (
    AttestationResponder,
    EnvironmentQuoteSource,
    GpuCcStatus,
    QuoteMaterial,
    TeeKind,
    decode_bundle,
    detect_tee,
    encode_bundle,
    parse_gpu_name,
    parse_nvidia_cc_status,
)
from zeon_worker.protocol import DType
from zeon_worker.tensor import decode_floats, encode_floats


def _f16(values):
    return encode_floats(list(values), DType.FLOAT16)


FIELD_P = (1 << 64) - 59


def _i64(values):
    return bytearray(struct.pack(f"<{len(values)}Q", *[int(v) % FIELD_P for v in values]))


def _u64s(data):
    return list(struct.unpack(f"<{len(data) // 8}Q", bytes(data)))


class FakeQuoteSource:
    def collect(self, challenge):
        return QuoteMaterial(
            tee_kind=TeeKind.TDX,
            gpu_cc_status=GpuCcStatus.ON,
            gpu_name="NVIDIA H100 80GB HBM3",
            tdx_quote=b"tdx-quote-bytes",
            sev_snp_report=b"",
            nvidia_report=b"nvidia-report-bytes",
            details=("test source",),
        )


def test_mode_a_executes_exact_step_range():
    seen = []

    def step(values, t):
        seen.append(t)
        return array("f", (v + 1.0 for v in values))

    worker = DiTWorker(step_fn=step)
    payload = _f16([0.0, 10.0])
    original = bytes(payload)
    out = worker.run(payload, DType.FLOAT16, (2,), 3, 6)
    assert seen == [3, 4, 5]
    assert decode_floats(out, DType.FLOAT16) == pytest.approx([3.0, 13.0], abs=1e-3)
    assert bytes(payload) == original


def test_mode_a_empty_range_returns_input_values():
    worker = DiTWorker()
    out = worker.run(_f16([1.5, -2.5]), DType.FLOAT16, (2,), 4, 4)
    assert decode_floats(out, DType.FLOAT16) == pytest.approx(
        [1.5, -2.5], abs=1e-3
    )


def test_mode_a_default_step_changes_values():
    worker = DiTWorker()
    out = worker.run(_f16([100.0, -100.0]), DType.FLOAT16, (2,), 0, 10)
    values = decode_floats(out, DType.FLOAT16)
    assert values[0] < 100.0
    assert values[1] > -100.0


def test_mode_a_rejects_invalid_ranges_and_shapes():
    worker = DiTWorker()
    for t_start, t_end in ((-1, 1), (5, 4), (0, 1001)):
        with pytest.raises(ValueError):
            worker.run(_f16([1.0]), DType.FLOAT16, (1,), t_start, t_end)
    with pytest.raises(ValueError):
        validate_range(0, 1001)
    with pytest.raises(ValueError):
        worker.run(_f16([1.0]), DType.FLOAT16, (2,), 0, 1)
    with pytest.raises(ValueError):
        worker.run(_f16([1.0]), DType.NONE, (1,), 0, 1)


def test_mode_a_step_must_preserve_size():
    def bad_step(values, t):
        return array("f", [1.0])

    worker = DiTWorker(step_fn=bad_step)
    with pytest.raises(ValueError):
        worker.run(_f16([1.0, 2.0]), DType.FLOAT16, (2,), 0, 1)


def test_mode_b_shares_sum_to_exact_field_result():
    weight = [[1, 2], [3, FIELD_P - 1]]
    bias = [10, 20]
    party0 = SecretShareLinearEvaluator(weight, bias, party_id=0)
    party1 = SecretShareLinearEvaluator(weight, bias, party_id=1)
    x_field = [2 << 16, 3 << 16]
    share0 = [12345, 67890]
    share1 = [(x_field[0] - share0[0]) % FIELD_P, (x_field[1] - share0[1]) % FIELD_P]
    out0, shape0 = party0.evaluate_share(_i64(share0), DType.INT64, (2,))
    out1, shape1 = party1.evaluate_share(_i64(share1), DType.INT64, (2,))
    assert shape0 == shape1 == (2,)
    y0 = _u64s(out0)
    y1 = _u64s(out1)
    combined = [(a + b) % FIELD_P for a, b in zip(y0, y1)]
    expected = [
        (x_field[0] * 1 + x_field[1] * 2 + 10) % FIELD_P,
        (x_field[0] * 3 + x_field[1] * (FIELD_P - 1) + 20) % FIELD_P,
    ]
    assert combined == expected


def test_mode_b_batch_shape():
    worker = SecretShareLinearEvaluator([[2, 0], [0, 2]], party_id=1)
    out, shape = worker.evaluate_share(
        _i64([1, 2, 3, 4]), DType.INT64, (2, 2)
    )
    assert shape == (2, 2)
    assert _u64s(out) == [2, 4, 6, 8]


def test_mode_b_has_no_reconstruction_entry_point():
    worker = SecretShareLinearEvaluator([[1]], party_id=0)
    assert not hasattr(worker, "reconstruct")
    assert not hasattr(worker, "combine_shares")


def test_mode_b_rejects_mismatched_share():
    worker = SecretShareLinearEvaluator([[1, 2]], party_id=0)
    with pytest.raises(ValueError):
        worker.evaluate_share(_i64([1]), DType.INT64, (1,))
    with pytest.raises(ValueError):
        worker.evaluate_share(_i64([1, 2, 3]), DType.INT64, (3,))
    with pytest.raises(ValueError):
        worker.evaluate_share(_f16([1.0, 2.0]), DType.FLOAT16, (2,))
    with pytest.raises(ValueError):
        SecretShareLinearEvaluator([[1.0], [1.0, 2.0]], party_id=0)
    with pytest.raises(ValueError):
        SecretShareLinearEvaluator([[1.0, 2.0]], party_id=0)
    with pytest.raises(ValueError):
        SecretShareLinearEvaluator([[1]], party_id=2)


def test_mode_c_fake_source_bundle_roundtrip_and_binding():
    responder = AttestationResponder(FakeQuoteSource())
    payload = bytearray(b"\x01" * 32)
    encoded = responder.respond(payload)
    bundle = decode_bundle(encoded)
    assert bundle.tee_kind is TeeKind.TDX
    assert bundle.gpu_cc_status is GpuCcStatus.ON
    assert bundle.gpu_name == "NVIDIA H100 80GB HBM3"
    assert bundle.tdx_quote == b"tdx-quote-bytes"
    assert bundle.nvidia_report == b"nvidia-report-bytes"
    assert bundle.attested is True
    assert len(bundle.challenge_digest) == 32
    assert payload == bytearray(b"\x01" * 32)


def test_mode_c_challenge_length_enforced():
    responder = AttestationResponder(FakeQuoteSource())
    with pytest.raises(ValueError):
        responder.respond(bytearray(b"x" * 8))
    with pytest.raises(ValueError):
        responder.respond(bytearray(b"x" * 65))


def test_mode_c_environment_source_handles_absence(tmp_path):
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("flags\t\t: fpu vme\n")
    source = EnvironmentQuoteSource(
        str(cpuinfo),
        exists=lambda path: False,
        runner=lambda *a, **k: (_ for _ in ()).throw(OSError("missing")),
    )
    material = source.collect(b"\x02" * 32)
    assert material.tee_kind is TeeKind.NONE
    assert material.gpu_cc_status is GpuCcStatus.UNAVAILABLE
    assert material.tdx_quote == b""
    assert material.nvidia_report == b""
    responder = AttestationResponder(source)
    bundle = decode_bundle(responder.respond(bytearray(b"\x02" * 32)))
    assert bundle.attested is False


def test_detect_tee_and_nvidia_parsers():
    assert detect_tee("flags: tdx_guest", exists=lambda p: False) is TeeKind.TDX
    assert detect_tee("flags: sev_snp", exists=lambda p: False) is TeeKind.SEV_SNP
    assert detect_tee("flags: fpu", exists=lambda p: False) is TeeKind.NONE
    assert detect_tee("", exists=lambda p: p == "/dev/tdx_guest") is TeeKind.TDX
    assert parse_nvidia_cc_status("CC State : ON") is GpuCcStatus.ON
    assert parse_nvidia_cc_status("CC State : OFF") is GpuCcStatus.OFF
    assert parse_nvidia_cc_status("nothing") is GpuCcStatus.UNKNOWN
    assert parse_gpu_name("\nNVIDIA H200\n") == "NVIDIA H200"
    assert parse_gpu_name("") == ""


def test_bundle_rejects_malformed():
    responder = AttestationResponder(FakeQuoteSource())
    encoded = responder.respond(bytearray(b"\x03" * 32))
    with pytest.raises(ValueError):
        decode_bundle(encoded[:-1])
    with pytest.raises(ValueError):
        decode_bundle(b"bad" + bytes(encoded[3:]))
    bundle = decode_bundle(encoded)
    assert decode_bundle(encode_bundle(bundle)) == bundle
