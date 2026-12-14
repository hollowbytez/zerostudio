import numpy as np
import pytest

from zeon_client.errors import MemoryOverlapError
from zeon_client.memory import SecureBuffer, StageLedger, zeroize_buffer


def test_zeroize_numpy_array():
    arr = np.full((4, 4), 7.5, dtype="<f2")
    zeroize_buffer(arr)
    assert np.all(arr == 0)


def test_zeroize_bytearray():
    buf = bytearray(b"secret-secret")
    zeroize_buffer(buf)
    assert bytes(buf) == b"\x00" * len(buf)


def test_secure_buffer_wipes_on_close():
    buf = SecureBuffer(b"session-key-material")
    raw = buf.mutable()
    assert bytes(raw) == b"session-key-material"
    buf.close()
    assert buf.closed
    assert bytes(raw) == b"\x00" * len(raw)
    with pytest.raises(ValueError):
        buf.bytes()


def test_secure_buffer_context_manager():
    with SecureBuffer(b"abc123") as buf:
        raw = buf.mutable()
        assert buf.bytes() == b"abc123"
    assert bytes(raw) == b"\x00" * 6


def test_stage_ledger_rejects_overlap():
    ledger = StageLedger()
    ledger.enter("text_encoder")
    with pytest.raises(MemoryOverlapError):
        ledger.enter("vae_decoder")
    ledger.exit("text_encoder")
    ledger.enter("vae_decoder")
    ledger.exit("vae_decoder")
    ledger.assert_idle()
    assert ledger.events[0] == ("enter", "text_encoder")


def test_zeroize_memoryview():
    buf = bytearray(b"abcdef")
    view = memoryview(buf)
    zeroize_buffer(view)
    assert bytes(buf) == b"\x00" * 6
