from array import array
from typing import Any
from collections.abc import Callable

from .protocol import DType
from .scrubbing import _AUTO, resolve_torch, scrub_objects, scrub_tensor, wipe_array
from .tensor import decode_floats, encode_floats

MAX_TIMESTEP = 1000


def _default_step(values: array, t: int) -> array:
    scale = 1.0 - 0.001 * max(0.0, (1000 - t) / 1000.0)
    return array("f", (value * scale for value in values))


def validate_range(t_start: int, t_end: int) -> None:
    if isinstance(t_start, bool) or isinstance(t_end, bool):
        raise ValueError("timesteps must be integers")
    if not isinstance(t_start, int) or not isinstance(t_end, int):
        raise ValueError("timesteps must be integers")
    if t_start < 0 or t_end > MAX_TIMESTEP or t_start > t_end:
        raise ValueError(f"invalid DiT step range [{t_start}, {t_end}]")


class DiTWorker:
    def __init__(
        self,
        *,
        step_fn: Callable[[array, int], Any] | None = None,
        torch_step_fn: Callable[[Any, int], Any] | None = None,
        torch_module: Any = _AUTO,
    ) -> None:
        self._step_fn = step_fn or _default_step
        self._torch_step_fn = torch_step_fn
        self._torch_module = torch_module

    def _run_torch(self, values: array, t_start: int, t_end: int) -> array:
        torch = resolve_torch(self._torch_module)
        if torch is None:
            raise RuntimeError("torch is not available")
        device = "cuda" if torch.cuda.is_available() else "cpu"
        current = None
        with torch.inference_mode():
            try:
                current = torch.tensor(
                    list(values), dtype=torch.float32, device=device
                )
                for t in range(t_start, t_end):
                    nxt = self._torch_step_fn(current, t)
                    if nxt is current:
                        raise ValueError("torch step must return a new tensor")
                    if nxt.numel() != current.numel():
                        raise ValueError("torch step changed tensor size")
                    scrub_tensor(current, torch_module=torch)
                    current = nxt
                result = array("f", current.detach().cpu().tolist())
                scrub_tensor(current, torch_module=torch)
                current = None
                return result
            finally:
                if current is not None:
                    scrub_tensor(current, torch_module=torch)

    def run(
        self,
        payload: bytearray,
        dtype: DType,
        shape: tuple[int, ...],
        t_start: int,
        t_end: int,
    ) -> bytearray:
        validate_range(t_start, t_end)
        if dtype not in (DType.FLOAT16, DType.BFLOAT16):
            raise ValueError("mode A requires float16 or bfloat16")
        count = 1
        for dim in shape:
            if dim < 1:
                raise ValueError("shape dimensions must be positive")
            count *= dim
        if len(payload) != count * 2:
            raise ValueError("payload length does not match shape")
        values = decode_floats(payload, dtype)
        current = values
        encoded: bytearray | None = None
        try:
            if self._torch_step_fn is not None and resolve_torch(self._torch_module) is not None:
                current = self._run_torch(values, t_start, t_end)
                encoded = encode_floats(current, dtype)
            else:
                for t in range(t_start, t_end):
                    nxt = array("f", self._step_fn(current, t))
                    if nxt is current:
                        raise ValueError("step_fn must return a new buffer")
                    if len(nxt) != len(current):
                        raise ValueError("step_fn changed tensor size")
                    wipe_array(current)
                    current = nxt
                encoded = encode_floats(current, dtype)
            return encoded
        finally:
            scrub_objects((values, current), torch_module=self._torch_module)


def execute_mode_a(
    payload: bytearray,
    dtype: DType,
    shape: tuple[int, ...],
    t_start: int,
    t_end: int,
    *,
    step_fn: Callable[[array, int], Any] | None = None,
    torch_step_fn: Callable[[Any, int], Any] | None = None,
) -> bytearray:
    worker = DiTWorker(step_fn=step_fn, torch_step_fn=torch_step_fn)
    return worker.run(payload, dtype, shape, t_start, t_end)
