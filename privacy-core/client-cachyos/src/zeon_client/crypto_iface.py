from __future__ import annotations

import importlib
import importlib.machinery
import importlib.util
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from .errors import CryptoContractError, CryptoCoreUnavailable

MODULE_CANDIDATES = ("zeon_core", "zeon_crypto")
_PROBE_PARAMS = (19456, 2, 1)


@dataclass
class CryptoBackend:
    kind: str
    module_name: str
    module: object = None

    @property
    def source(self) -> str:
        return self.kind


def _client_root() -> Path:
    return Path(__file__).resolve().parents[2]


def discover_crypto_core_paths(explicit: str | Path | None = None) -> list[Path]:
    env_value = explicit or os.environ.get("ZEON_CRYPTO_CORE_PATH")
    if env_value:
        return [Path(env_value).expanduser()]
    return [
        _client_root().parent / "crypto-core",
        _client_root() / "crypto-core",
        Path("/crypto-core"),
    ]


def _load_extension(path: Path, module_name: str) -> ModuleType:
    loader = importlib.machinery.ExtensionFileLoader(module_name, str(path))
    spec = importlib.util.spec_from_file_location(module_name, str(path), loader=loader)
    if spec is None or spec.loader is None:
        raise CryptoContractError(f"cannot build import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _module_from_dir(directory: Path) -> ModuleType | None:
    if not directory.is_dir():
        return None
    search_dirs = [directory]
    search_dirs.extend(sorted(directory.glob(".venv/lib/python*/site-packages")))
    search_dirs.extend(sorted(directory.glob(".venv/lib/*/site-packages")))
    search_dirs.extend(sorted(directory.glob("site-packages")))
    for base in search_dirs:
        if not base.is_dir():
            continue
        for candidate in MODULE_CANDIDATES:
            package = base / candidate
            if package.is_dir():
                for extension in sorted(package.glob("*.so")):
                    return _load_extension(extension, candidate)
                init_file = package / "__init__.py"
                if init_file.is_file():
                    spec = importlib.util.spec_from_file_location(candidate, init_file, submodule_search_locations=[str(package)])
                    if spec is not None and spec.loader is not None:
                        module = importlib.util.module_from_spec(spec)
                        import sys

                        sys.modules.setdefault(candidate, module)
                        try:
                            spec.loader.exec_module(module)
                            return module
                        except Exception:
                            continue
            for extension in sorted(base.glob(f"{candidate}*.so")):
                return _load_extension(extension, candidate)
            single = base / f"{candidate}.py"
            if single.is_file():
                spec = importlib.util.spec_from_file_location(candidate, single)
                if spec is not None and spec.loader is not None:
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    return module
    return None


def _classify(module: ModuleType) -> str | None:
    if all(callable(getattr(module, name, None)) or hasattr(module, name) for name in ("Vault", "Initiator", "Responder", "Session", "bucket_len")):
        return "zeon_crypto"
    if hasattr(module, "Client") and callable(getattr(module, "ztensor_build", None)):
        return "zeon_core"
    return None


def _validate_zeon_crypto(module: ModuleType) -> None:
    name = module.__name__
    try:
        if module.bucket_len(0) != 256 or module.bucket_len(237) != 512:
            raise CryptoContractError(f"{name}.bucket_len does not match ZEONP bucket boundaries")
    except CryptoContractError:
        raise
    except Exception as exc:
        raise CryptoContractError(f"{name}.bucket_len failed: {exc}") from exc
    try:
        with tempfile.TemporaryDirectory(prefix="zeon-crypto-probe-") as raw:
            base = Path(raw)
            password = secrets.token_bytes(24)
            vault_a = module.Vault.create(str(base / "a.vault"), password, _PROBE_PARAMS)
            vault_b = module.Vault.create(str(base / "b.vault"), password, _PROBE_PARAMS)
            initiator = module.Initiator(vault_a, vault_b.fingerprint())
            responder = module.Responder(vault_b, vault_a.fingerprint(), 1)
            msg1 = initiator.start()
            msg2 = responder.respond(msg1)
            msg3 = initiator.accept(msg2)
            msg4 = responder.accept(msg3)
            session_a = initiator.finish(msg4)
            session_b = responder.finish()
            frame = session_a.seal(0x20, b"zeon-contract-probe")
            opened = session_b.open(frame)
            payload = opened[1] if isinstance(opened, tuple) else opened
            if payload != b"zeon-contract-probe":
                raise CryptoContractError(f"{name} seal/open round-trip mismatch")
            try:
                session_b.open(frame)
            except Exception:
                pass
            else:
                raise CryptoContractError(f"{name} Session.open accepted a replayed frame")
            vault_a.wipe()
            vault_b.wipe()
    except CryptoContractError:
        raise
    except Exception as exc:
        raise CryptoContractError(f"{name} handshake probe failed: {exc}") from exc


def _validate_zeon_core(module: ModuleType) -> None:
    required = ("Client", "Worker", "Session", "SecretHandle", "argon2id_derive", "vault_create", "ztensor_build", "ztensor_parse", "check_provider_independence", "slh_identity_generate", "ZeonError")
    missing = [name for name in required if not hasattr(module, name)]
    if missing:
        raise CryptoContractError(f"zeon_core contract surface incomplete, missing: {', '.join(missing)}")
    try:
        blob = module.ztensor_build(1, [2, 2], b"\x00\x3c" * 4, 1)
        info = module.ztensor_parse(blob)
        if int(info.dtype) != 1 or tuple(info.shape) != (2, 2):
            raise CryptoContractError("zeon_core ztensor round-trip mismatch")
    except CryptoContractError:
        raise
    except Exception as exc:
        raise CryptoContractError(f"zeon_core ztensor probe failed: {exc}") from exc


def _validate_module(module: ModuleType) -> CryptoBackend:
    kind = _classify(module)
    if kind == "zeon_crypto":
        _validate_zeon_crypto(module)
        return CryptoBackend(kind="zeon_crypto", module_name=module.__name__, module=module)
    if kind == "zeon_core":
        _validate_zeon_core(module)
        return CryptoBackend(kind="zeon_core", module_name=module.__name__, module=module)
    raise CryptoContractError(f"crypto module {module.__name__!r} exposes neither the zeon_crypto (Vault/Initiator/Responder/Session) nor the zeon_core (Client/Session/ztensor) contract surface")


def load_crypto_backend(explicit: str | Path | None = None) -> CryptoBackend:
    tried: list[str] = []
    for candidate in discover_crypto_core_paths(explicit):
        tried.append(str(candidate))
        if candidate.is_file() and candidate.suffix == ".so":
            stem = candidate.name.split(".", 1)[0]
            return _validate_module(_load_extension(candidate, stem))
        module = _module_from_dir(candidate)
        if module is not None:
            return _validate_module(module)
    for name in MODULE_CANDIDATES:
        tried.append(f"import:{name}")
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        return _validate_module(module)
    detail = ", ".join(tried)
    raise CryptoCoreUnavailable(f"crypto-core PyO3 module not found (tried: {detail}); build ../crypto-core (maturin develop --release)")
