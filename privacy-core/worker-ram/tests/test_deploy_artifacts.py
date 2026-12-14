import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "deploy"

pytestmark = pytest.mark.skipif(
    not DEPLOY.is_dir(), reason="deploy directory not present"
)


def _read(relative):
    return (DEPLOY / relative).read_text()


def test_shell_scripts_pass_syntax_check():
    for script in sorted(DEPLOY.glob("*.sh")):
        result = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True, timeout=30
        )
        assert result.returncode == 0, f"{script}: {result.stderr}"


def test_setup_script_packages_and_crypto_build():
    text = _read("setup-cachyos.sh")
    for package in (
        "rust", "cargo", "maturin", "openssh", "wireguard-tools", "nftables",
    ):
        assert package in text
    assert "pacman" in text
    assert "crypto-core" in text
    assert "maturin" in text


def test_launch_script_is_ram_only():
    text = _read("launch-worker-shm.sh")
    for needle in (
        "/dev/shm",
        "tmpfs",
        "PYTHONDONTWRITEBYTECODE=1",
        "HISTFILE=/dev/null",
        "PYTHONHISTFILE=/dev/null",
        "ulimit -c 0",
        "zeon_worker",
    ):
        assert needle in text


def test_nftables_is_loopback_only_default_drop():
    text = _read("nftables-loopback.conf")
    assert "flush ruleset" in text
    assert text.count("policy drop") >= 3
    assert 'iif "lo" accept' in text
    assert "forward" in text
    assert "127.0.0.0/8" in text


def test_systemd_units_are_hardened_and_loopback():
    worker = _read("systemd/user/zeon-worker.service")
    assert "127.0.0.1" in worker
    assert "launch-worker-shm.sh" in worker
    assert "NoNewPrivileges=true" in worker
    assert "LimitCORE=0" in worker
    assert "UMask=0077" in worker
    tunnel = _read("systemd/user/zeon-pq-tunnel.service")
    assert "pq-tunnel.sh up" in tunnel
    assert "RemainAfterExit=yes" in tunnel
    client = _read("systemd/user/zeon-client.service")
    assert "zeon_worker.client" in client
    assert "127.0.0.1" in client
