import types
from pathlib import Path

import pytest

from zeon_client.crypto_iface import _classify, _validate_module, load_crypto_backend
from zeon_client.errors import CryptoContractError, CryptoCoreUnavailable

ROOT = Path(__file__).resolve().parents[1]


def test_fallback_removed_and_missing_core_fails_closed(tmp_path, monkeypatch):
    def no_module(name):
        raise ImportError(name)

    monkeypatch.setattr("importlib.import_module", no_module)
    with pytest.raises(CryptoCoreUnavailable):
        load_crypto_backend(explicit=tmp_path / "absent")
    with pytest.raises(TypeError):
        load_crypto_backend(explicit=tmp_path / "absent", allow_fallback=True)
    import zeon_client.crypto_iface as iface

    assert not hasattr(iface, "_fallback_core")
    assert not hasattr(iface, "CryptoCore")
    import zeon_client.transport as transport

    assert not hasattr(transport, "FallbackSecureChannel")
    assert not hasattr(transport, "FakeDiffusionServer")


def test_real_crypto_core_backend_loads_and_validates():
    try:
        loaded = load_crypto_backend()
    except CryptoCoreUnavailable:
        pytest.skip("crypto-core PyO3 module not built in this workspace")
    assert loaded.kind in ("zeon_crypto", "zeon_core")
    assert loaded.module is not None


def test_strict_contract_rejects_module_without_known_surface():
    broken = types.ModuleType("broken_core")
    broken.generate_session_key = lambda: b"x" * 32
    with pytest.raises(CryptoContractError):
        _validate_module(broken)


def test_classify_recognizes_both_surfaces():
    crypto_module = types.ModuleType("zeon_crypto")
    for name in ("Vault", "Initiator", "Responder", "Session", "bucket_len"):
        setattr(crypto_module, name, object)
    assert _classify(crypto_module) == "zeon_crypto"
    core_module = types.ModuleType("zeon_core")
    core_module.Client = object
    core_module.ztensor_build = lambda *args: b""
    assert _classify(core_module) == "zeon_core"
    assert _classify(types.ModuleType("empty")) is None


def test_zeon_core_probe_roundtrip_with_fake_module():
    fake = types.ModuleType("zeon_core")
    fake.Client = type("Client", (), {})
    fake.Worker = type("Worker", (), {})
    fake.SecretHandle = type("SecretHandle", (), {})
    fake.check_provider_independence = lambda *args: None
    fake.slh_identity_generate = lambda: (b"p" * 64, b"s" * 128)
    fake.Session = type("Session", (), {})
    fake.ZeonError = type("ZeonError", (Exception,), {})
    fake.argon2id_derive = lambda *args: b"k" * 32
    fake.vault_create = lambda *args: b"v" * 96

    class Info:
        dtype = 1
        shape = (2, 2)
        flags = 1
        sha256 = b"\x00" * 32

    fake.ztensor_build = lambda dtype, shape, data, flags: b"blob"
    fake.ztensor_parse = lambda blob: Info()
    loaded = _validate_module(fake)
    assert loaded.kind == "zeon_core"


def test_contract_document_covers_both_surfaces():
    contract = ROOT / "docs" / "crypto-contract.md"
    assert contract.is_file()
    text = contract.read_text(encoding="utf-8")
    assert "zeon_crypto" in text and "zeon_core" in text
    assert "ZTENSOR1" in text
