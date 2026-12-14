import ctypes
import gc
from array import array
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

_AUTO = object()


def wipe_buffer(buffer: bytearray) -> None:
    if not isinstance(buffer, bytearray):
        raise TypeError("wipe_buffer requires a mutable bytearray")
    if not buffer:
        return
    view = (ctypes.c_char * len(buffer)).from_buffer(buffer)
    ctypes.memset(view, 0, len(buffer))


def wipe_array(values: array) -> None:
    if not isinstance(values, array):
        raise TypeError("wipe_array requires an array instance")
    nbytes = len(values) * values.itemsize
    if nbytes == 0:
        return
    view = (ctypes.c_char * nbytes).from_buffer(values)
    ctypes.memset(view, 0, nbytes)


def resolve_torch(explicit: Any = _AUTO) -> Any | None:
    if explicit is not _AUTO:
        return explicit
    try:
        import torch
    except ImportError:
        return None
    return torch


def cuda_is_available(torch_module: Any = _AUTO) -> bool:
    torch = resolve_torch(torch_module)
    if torch is None:
        return False
    try:
        return bool(torch.cuda.is_available())
    except Exception:
        return False


def synchronize_cuda(torch_module: Any = _AUTO) -> None:
    torch = resolve_torch(torch_module)
    if torch is not None and cuda_is_available(torch):
        torch.cuda.synchronize()


def empty_cuda_cache(torch_module: Any = _AUTO) -> None:
    torch = resolve_torch(torch_module)
    if torch is not None and cuda_is_available(torch):
        torch.cuda.empty_cache()


def scrub_tensor(tensor: Any, *, torch_module: Any = _AUTO) -> None:
    if isinstance(tensor, bytearray):
        wipe_buffer(tensor)
        return
    if isinstance(tensor, array):
        wipe_array(tensor)
        return
    zero = getattr(tensor, "zero_", None)
    if callable(zero):
        zero()
        return
    raise TypeError(f"unsupported buffer type for scrubbing: {type(tensor).__name__}")


def scrub_objects(objects: Iterable[Any], *, torch_module: Any = _AUTO) -> None:
    items = list(objects)
    for item in items:
        if item is None:
            continue
        scrub_tensor(item, torch_module=torch_module)
    del items
    gc.collect()
    synchronize_cuda(torch_module)
    empty_cuda_cache(torch_module)


@contextmanager
def scrubbed(*objects: Any, torch_module: Any = _AUTO) -> Iterator[None]:
    try:
        yield
    finally:
        scrub_objects(objects, torch_module=torch_module)
