import struct
from collections.abc import Sequence

from .protocol import DType
from .scrubbing import wipe_buffer

FIELD_P = (1 << 64) - 59


def _as_field(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("mode B weights and bias must be integers")
    return value % FIELD_P


class SecretShareLinearEvaluator:
    def __init__(
        self,
        weight: Sequence[Sequence[int]],
        bias: Sequence[int] | None = None,
        *,
        party_id: int = 0,
    ) -> None:
        if party_id not in (0, 1) or isinstance(party_id, bool):
            raise ValueError("party_id must be 0 or 1")
        rows = [[_as_field(v) for v in row] for row in weight]
        if not rows or len(rows[0]) == 0:
            raise ValueError("weight must be a non-empty matrix")
        in_features = len(rows[0])
        if any(len(row) != in_features for row in rows):
            raise ValueError("weight rows must all have the same length")
        if bias is None:
            bias_values = [0] * len(rows)
        else:
            bias_values = [_as_field(v) for v in bias]
            if len(bias_values) != len(rows):
                raise ValueError("bias length must match weight output features")
        self._weight = rows
        self._bias = bias_values
        self._party_id = party_id
        self._in_features = in_features
        self._out_features = len(rows)

    @classmethod
    def from_flat(
        cls,
        flat: Sequence[int],
        out_features: int,
        in_features: int,
        bias: Sequence[int] | None = None,
        *,
        party_id: int = 0,
    ) -> "SecretShareLinearEvaluator":
        if out_features < 1 or in_features < 1:
            raise ValueError("weight dimensions must be positive")
        if len(flat) != out_features * in_features:
            raise ValueError("flat weight length does not match dimensions")
        weight = [
            list(flat[row * in_features:(row + 1) * in_features])
            for row in range(out_features)
        ]
        return cls(weight, bias, party_id=party_id)

    @property
    def party_id(self) -> int:
        return self._party_id

    @property
    def in_features(self) -> int:
        return self._in_features

    @property
    def out_features(self) -> int:
        return self._out_features

    def evaluate_i64_bytes(
        self,
        data: bytes | bytearray,
        shape: tuple[int, ...],
    ) -> tuple[bytes, tuple[int, ...]]:
        if len(shape) not in (1, 2):
            raise ValueError("mode B shape must be [in] or [batch, in]")
        if shape[-1] != self._in_features:
            raise ValueError("input share width does not match weight input features")
        batch = shape[0] if len(shape) == 2 else 1
        if batch < 1 or any(dim < 1 for dim in shape):
            raise ValueError("shape dimensions must be positive")
        count = batch * self._in_features
        if len(data) != count * 8:
            raise ValueError("payload length does not match shape")
        shares = struct.unpack(f"<{count}Q", bytes(data))
        out_shape = (batch, self._out_features) if len(shape) == 2 else (self._out_features,)
        out = bytearray(8 * batch * self._out_features)
        pos = 0
        for row_index in range(batch):
            base = row_index * self._in_features
            for out_index in range(self._out_features):
                acc = self._bias[out_index] if self._party_id == 0 else 0
                weight_row = self._weight[out_index]
                total = acc
                for in_index in range(self._in_features):
                    share = shares[base + in_index]
                    if share >= FIELD_P:
                        raise ValueError("mode B share element outside field")
                    total = (total + share * weight_row[in_index]) % FIELD_P
                struct.pack_into("<Q", out, pos * 8, total)
                pos += 1
        return bytes(out), out_shape

    def evaluate_share(
        self,
        payload: bytearray,
        dtype: DType,
        shape: tuple[int, ...],
    ) -> tuple[bytearray, tuple[int, ...]]:
        if dtype is not DType.INT64:
            raise ValueError("mode B requires int64 field shares")
        try:
            encoded, out_shape = self.evaluate_i64_bytes(bytes(payload), shape)
            return bytearray(encoded), out_shape
        finally:
            wipe_buffer(payload)

    def run(
        self,
        payload: bytearray,
        dtype: DType,
        shape: tuple[int, ...],
    ) -> tuple[bytearray, tuple[int, ...]]:
        return self.evaluate_share(payload, dtype, shape)

