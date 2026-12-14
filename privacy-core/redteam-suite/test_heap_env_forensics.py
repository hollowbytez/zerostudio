import gc
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

zeon_core = pytest.importorskip("zeon_core")

from zeonp_test_helpers import build_node_config, job_contexts, make_identity

ROOT = Path(__file__).resolve().parents[1]


def _count_str_copies(needle: str) -> int:
    gc.collect()
    return sum(1 for obj in gc.get_objects() if isinstance(obj, str) and obj is not needle and needle in obj)


def test_secret_handle_reads_prompt_file_and_wipes():
    with tempfile.TemporaryDirectory(dir="/dev/shm") as raw:
        prompt_path = Path(raw) / "prompt.txt"
        marker = b"handle-prompt-marker-41bd"
        prompt_path.write_bytes(marker)
        handle = zeon_core.SecretHandle.from_file(str(prompt_path))
        assert len(handle) == len(marker)
        text = marker.decode()
        handle.wipe()
        assert handle.is_wiped() and len(handle) == 0
        assert _count_str_copies(text) == 0
        del handle


def test_cli_prompt_stdin_fd_path_uses_secret_handle(tmp_path, monkeypatch):
    from zeon_client.cli import _read_prompt_handle

    read_fd, write_fd = os.pipe()
    marker_text = "stdin-handle-marker-77ac"
    os.write(write_fd, marker_text.encode())
    os.close(write_fd)

    class FakeBuffer:
        def fileno(self):
            return read_fd

    class FakeStdin:
        buffer = FakeBuffer()

        def fileno(self):
            return read_fd

    monkeypatch.setattr(sys, "stdin", FakeStdin())
    args = SimpleNamespace(prompt=None, prompt_file=None, unsafe_argv_prompt=False)
    handle = _read_prompt_handle(args, zeon_core)
    os.close(read_fd)
    try:
        assert len(handle) == len(marker_text)
        assert _count_str_copies(marker_text) == 0
    finally:
        handle.wipe()
    assert handle.is_wiped()
    del handle


def test_worker_subprocess_env_scrubbed_in_proc_environ():
    runtime = Path(tempfile.mkdtemp(prefix="zeon-env-test-", dir="/dev/shm"))
    attempts = []
    proc = None
    try:
        client_identity = make_identity()
        worker_identity = make_identity()
        worker_cfg, worker_vault, worker_pw = build_node_config("worker", "worker-1", "client", "client-1", client_identity, worker_identity)
        (runtime / "worker-config.json").write_bytes(json.dumps(worker_cfg).encode())
        (runtime / "worker.vault").write_bytes(worker_vault)
        (runtime / "worker-password.bin").write_bytes(worker_pw)
        _job_client, job_worker, _base = job_contexts("A", b"env-test-manifest")
        (runtime / "job.json").write_bytes(job_worker)
        venv_glob = str(ROOT / "crypto-core" / ".venv" / "lib" / "python*" / "site-packages")
        import glob as _glob

        site_packages = _glob.glob(venv_glob)
        pythonpath = str(ROOT / "worker-ram" / "src")
        if site_packages:
            pythonpath += os.pathsep + site_packages[0]
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "USER": os.environ.get("USER", "tester"),
            "HOME": str(runtime),
            "PYTHONPATH": pythonpath,
            "NVIDIA_API_KEY": "nvidia-secret-marker-31415",
            "HOST_SESSION_PASSWORD": "host-session-secret-marker-27182",
            "GITHUB_TOKEN": "github-secret-marker-16180",
        }
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "zeon_worker",
                "--mode", "A",
                "--host", "127.0.0.1",
                "--port", "0",
                "--worker-config", str(runtime / "worker-config.json"),
                "--vault-file", str(runtime / "worker.vault"),
                "--vault-password-file", str(runtime / "worker-password.bin"),
                "--job-context-file", str(runtime / "job.json"),
                "--no-bootstrap",
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = proc.stdout.readline() if proc.stdout else ""
        assert "listening on" in line, line
        deadline = time.time() + 10
        environ_bytes = b""
        while time.time() < deadline:
            try:
                environ_bytes = Path(f"/proc/{proc.pid}/environ").read_bytes()
            except OSError:
                time.sleep(0.05)
                continue
            if environ_bytes:
                break
        assert environ_bytes, "no /proc environ captured"
        for marker in (b"nvidia-secret-marker", b"host-session-secret-marker", b"github-secret-marker"):
            assert marker not in environ_bytes
        assert b"ZEON_" in environ_bytes or b"PATH=" in environ_bytes
        proc.send_signal(signal.SIGTERM)
        attempts.append(proc.wait(timeout=15))
        assert attempts[-1] == 0
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        import shutil

        shutil.rmtree(runtime, ignore_errors=True)


def test_weight_pin_tamper_aborts_worker_and_client_verify():
    import hashlib as _hashlib

    from zeon_client.backends import verify_file_sha256
    from zeon_worker.weights import verify_weight_manifest

    with tempfile.TemporaryDirectory(dir="/dev/shm") as raw:
        base = Path(raw)
        model = base / "model.gguf"
        model.write_bytes(b"original-weights")
        manifest = base / "weights.json"
        manifest.write_text(json.dumps({"model.gguf": _hashlib.sha256(b"original-weights").hexdigest()}))
        assert verify_weight_manifest(manifest, root=base)["model.gguf"]
        verify_file_sha256(model, _hashlib.sha256(b"original-weights").hexdigest())
        model.write_bytes(b"tampered-weights!")
        with pytest.raises(Exception):
            verify_weight_manifest(manifest, root=base)
        with pytest.raises(Exception):
            verify_file_sha256(model, _hashlib.sha256(b"original-weights").hexdigest())
        from zeon_worker.server import ZeonPWorkerConfig, ZeonPWorkerServer

        with pytest.raises(Exception):
            ZeonPWorkerServer(
                "127.0.0.1", 0, ZeonPWorkerConfig(mode="A"),
                worker_instance=object(), job_context_json=b"{}",
                weight_manifest=manifest, weight_root=base,
            )
