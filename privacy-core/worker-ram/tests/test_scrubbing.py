from array import array

import pytest

from zeon_worker.scrubbing import (
    empty_cuda_cache,
    scrub_objects,
    scrub_tensor,
    scrubbed,
    synchronize_cuda,
    wipe_array,
    wipe_buffer,
)


class FakeTensor:
    def __init__(self, values):
        self.values = list(values)
        self.zero_calls = 0

    def zero_(self):
        self.zero_calls += 1
        self.values = [0.0] * len(self.values)
        return self


class FakeCuda:
    def __init__(self, events):
        self.events = events

    def is_available(self):
        return True

    def synchronize(self):
        self.events.append("synchronize")

    def empty_cache(self):
        self.events.append("empty_cache")


class FakeTorch:
    def __init__(self):
        self.events = []
        self.cuda = FakeCuda(self.events)


def test_wipe_buffer_zeroes_bytes():
    buffer = bytearray(b"secret-latent-data")
    wipe_buffer(buffer)
    assert buffer == bytearray(len(buffer))


def test_wipe_buffer_empty_is_noop():
    buffer = bytearray()
    wipe_buffer(buffer)
    assert buffer == bytearray()


def test_wipe_buffer_rejects_immutable():
    with pytest.raises(TypeError):
        wipe_buffer(b"immutable")


def test_wipe_array_zeroes():
    values = array("f", [1.0, 2.0, 3.0])
    wipe_array(values)
    assert list(values) == [0.0, 0.0, 0.0]


def test_scrub_tensor_calls_zero_():
    tensor = FakeTensor([1.0, 2.0])
    scrub_tensor(tensor, torch_module=None)
    assert tensor.values == [0.0, 0.0]
    assert tensor.zero_calls == 1


def test_scrub_objects_synchronizes_then_empties_cache():
    torch = FakeTorch()
    tensor = FakeTensor([5.0])
    buffer = bytearray(b"abcd")
    scrub_objects([tensor, buffer], torch_module=torch)
    assert tensor.values == [0.0]
    assert buffer == bytearray(4)
    assert torch.events == ["synchronize", "empty_cache"]


def test_scrubbed_context_runs_on_exception():
    tensor = FakeTensor([9.0])
    with pytest.raises(RuntimeError):
        with scrubbed(tensor, torch_module=None):
            raise RuntimeError("boom")
    assert tensor.values == [0.0]


def test_cuda_helpers_noop_without_torch():
    synchronize_cuda(None)
    empty_cuda_cache(None)


def test_cuda_helpers_delegate_to_torch():
    torch = FakeTorch()
    synchronize_cuda(torch)
    empty_cuda_cache(torch)
    assert torch.events == ["synchronize", "empty_cache"]


def test_scrub_rejects_unsupported_type():
    with pytest.raises(TypeError):
        scrub_objects([object()], torch_module=None)
