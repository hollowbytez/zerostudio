import numpy as np

HAYSTACK_MIN_TRAJECTORIES = 8
HAYSTACK_MAX_TRAJECTORIES = 32
MSG_HAYSTACK_BATCH = 0x32
MSG_HAYSTACK_RESULT = 0x52


def _scrub_array(array: np.ndarray) -> None:
    if array.size:
        array.flat[:] = 0


class HaystackBatchEvaluator:
    def __init__(self, step_fn=None) -> None:
        self._step_fn = step_fn
        self.captured_batches: list[np.ndarray] = []

    def _default_slot(self, slot: np.ndarray) -> np.ndarray:
        return (slot.astype(np.float32) * np.float32(0.999)).astype("<f2")

    def evaluate_batch(
        self, tensor: np.ndarray, dtype_name: str, flags: int
    ) -> tuple[np.ndarray, str, int]:
        array = np.asarray(tensor)
        if array.ndim < 2 or array.ndim > 4:
            raise ValueError(
                "HAYSTACK_INVALID: haystack batch must have rank 2..4 with a leading trajectory axis"
            )
        slots = int(array.shape[0])
        if not HAYSTACK_MIN_TRAJECTORIES <= slots <= HAYSTACK_MAX_TRAJECTORIES:
            raise ValueError(
                f"HAYSTACK_INVALID: trajectory count must be in {HAYSTACK_MIN_TRAJECTORIES}..{HAYSTACK_MAX_TRAJECTORIES}"
            )
        self.captured_batches.append(np.array(array, copy=True))
        outputs = []
        try:
            for index in range(slots):
                slot = np.array(array[index], copy=True)
                try:
                    if self._step_fn is not None:
                        out = np.asarray(self._step_fn(slot))
                    else:
                        out = self._default_slot(slot)
                finally:
                    _scrub_array(slot)
                if tuple(out.shape) != tuple(array.shape[1:]):
                    raise ValueError(
                        "HAYSTACK_INVALID: worker step changed trajectory shape"
                    )
                outputs.append(np.ascontiguousarray(out, dtype=array.dtype))
            result = np.stack(outputs).astype(array.dtype, copy=False)
            return result, dtype_name, int(flags)
        finally:
            for out in outputs:
                _scrub_array(out)
            _scrub_array(array)
