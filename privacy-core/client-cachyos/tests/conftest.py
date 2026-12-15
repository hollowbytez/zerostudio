import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zeon_client.crypto_iface import load_crypto_backend
from zeon_client.memory import StageLedger


@pytest.fixture(scope="session")
def backend():
    return load_crypto_backend()


@pytest.fixture()
def ledger():
    return StageLedger()


@pytest.fixture()
def small_embeddings():
    return np.arange(12, dtype="<f2").reshape(3, 4) / np.float32(4.0)
