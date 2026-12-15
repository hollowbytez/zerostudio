import hashlib
import json
from pathlib import Path


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_weight_manifest(manifest: str | Path | dict) -> dict[str, str]:
    if isinstance(manifest, dict):
        raw = manifest
    else:
        raw = json.loads(Path(manifest).read_text(encoding="utf-8"))
    weights = raw.get("weights", raw) if isinstance(raw, dict) else None
    if not isinstance(weights, dict) or not weights:
        raise ValueError("weight manifest must map file names to sha256 hex digests")
    result: dict[str, str] = {}
    for name, digest in weights.items():
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError(f"weight manifest entry for {name!r} is not a sha256 hex digest")
        result[str(name)] = digest.lower()
    return result


def verify_weight_manifest(
    manifest: str | Path | dict,
    *,
    root: str | Path | None = None,
) -> dict[str, str]:
    pins = load_weight_manifest(manifest)
    base = Path(root) if root is not None else None
    for name, expected in pins.items():
        candidate = Path(name)
        if not candidate.is_absolute() and base is not None:
            candidate = base / name
        if not candidate.is_file():
            raise ValueError(f"weight integrity check failed: file not found: {candidate}")
        actual = sha256_file(candidate)
        if actual.lower() != expected:
            raise ValueError(f"weight integrity pin mismatch for {candidate}")
    return pins
