import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
for _candidate in sorted((pathlib.Path(__file__).resolve().parents[2] / "crypto-core" / ".venv" / "lib").glob("python*/site-packages")):
    sys.path.insert(0, str(_candidate))

from zeon_worker.protocol import DType
from zeon_worker.tensor import encode_floats


@pytest.fixture
def f16_buffer():
    def _make(values):
        return encode_floats(list(values), DType.FLOAT16)

    return _make


@pytest.fixture
def bf16_buffer():
    def _make(values):
        return encode_floats(list(values), DType.BFLOAT16)

    return _make
