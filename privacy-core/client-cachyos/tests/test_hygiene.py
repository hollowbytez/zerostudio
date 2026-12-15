import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "zeon_client"

FORBIDDEN_MODULE_FRAGMENTS = ("pic" + "kle", "tor" + "ch")
FORBIDDEN_CALL_FRAGMENTS = ("tor" + "ch." + "load", "eval" + "(", "exec" + "(")


def _python_files(root: Path):
    return sorted(root.rglob("*.py"))


def test_no_unsafe_deserialization_or_code_execution_in_src():
    for path in _python_files(SRC):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported = [alias.name for alias in node.names]
                assert not any(name.split(".")[0] in FORBIDDEN_MODULE_FRAGMENTS for name in imported), (path, imported)
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in FORBIDDEN_MODULE_FRAGMENTS, (path, node.module)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                rendered = ast.unparse(node.func)
                assert not any(fragment in rendered for fragment in FORBIDDEN_CALL_FRAGMENTS), (path, rendered)
        text = path.read_text(encoding="utf-8")
        for fragment in FORBIDDEN_CALL_FRAGMENTS:
            assert fragment not in text, (path, fragment)


def test_no_weakened_host_key_or_forwarding_options():
    weakened = "StrictHostKeyChecking=" + "no"
    forwarding_all = "ClearAllForwardings=" + "yes"
    for path in _python_files(SRC):
        text = path.read_text(encoding="utf-8")
        assert weakened not in text, path
        assert forwarding_all not in text, path


def test_source_has_no_redundant_comment_blocks():
    for path in _python_files(SRC):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#") and not stripped.startswith("#!"):
                raise AssertionError(f"{path}:{line_number}: inline-only comments are not permitted in src: {line!r}")


def test_required_hardening_literals_present():
    tunnel_text = (SRC / "tunnel.py").read_text(encoding="utf-8")
    assert "mlkem768x25519-sha256" in tunnel_text
    assert "StrictHostKeyChecking=yes" in tunnel_text
    assert "127.0.0.1" in tunnel_text
    pipeline_text = (SRC / "pipeline.py").read_text(encoding="utf-8")
    assert "text_encoder" in pipeline_text and "vae_decoder" in pipeline_text
    memory_text = (SRC / "memory.py").read_text(encoding="utf-8")
    assert "memset" in memory_text
    assert "ctypes" in memory_text
