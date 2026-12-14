from __future__ import annotations

import os
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from .backends import _scrubbed_env
from .errors import TunnelError
from .memory import zeroize_buffer

PQ_KEX = "mlkem768x25519-sha256"


def ssh_supports_pq(ssh_binary: str = "ssh") -> bool:
    binary = shutil.which(ssh_binary) or (ssh_binary if Path(ssh_binary).is_file() else None)
    if binary is None:
        return False
    try:
        proc = subprocess.run([binary, "-Q", "kex"], capture_output=True, text=True, timeout=10, env=_scrubbed_env(), check=False)
    except OSError:
        return False
    return PQ_KEX in proc.stdout.splitlines()


def assert_no_secrets_in_argv(argv: list[str], secrets_values: list[str], environ: dict[str, str] | None = None) -> None:
    haystacks = list(argv)
    if environ:
        haystacks.extend(environ.values())
    for secret in secrets_values:
        if not secret:
            continue
        if any(secret in item for item in haystacks):
            raise TunnelError("secret material would be exposed in argv or environment")


def _require_file(path: Path, label: str) -> Path:
    resolved = Path(path)
    if not resolved.is_file():
        raise TunnelError(f"{label} file not found: {resolved}")
    return resolved


def build_ssh_argv(
    *,
    host: str,
    known_hosts: Path,
    identity_file: Path | None = None,
    user: str = "zeon",
    remote_host: str = "127.0.0.1",
    remote_port: int = 7860,
    local_port: int = 17860,
    ssh_port: int = 22,
    ssh_binary: str = "ssh",
) -> list[str]:
    if not host:
        raise TunnelError("remote host is required")
    if not 1 <= local_port <= 65535 or not 1 <= remote_port <= 65535 or not 1 <= ssh_port <= 65535:
        raise TunnelError("port out of range")
    known = _require_file(Path(known_hosts), "known_hosts")
    argv = [
        ssh_binary,
        "-N",
        "-L",
        f"127.0.0.1:{local_port}:{remote_host}:{remote_port}",
        "-o",
        f"KexAlgorithms={PQ_KEX}",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-p",
        str(ssh_port),
    ]
    if identity_file is not None:
        identity = _require_file(Path(identity_file), "identity")
        argv.extend(["-i", str(identity)])
    argv.append(f"{user}@{host}")
    assert "127.0.0.1:" in " ".join(argv)
    return argv


class SshTunnel:
    def __init__(
        self,
        argv: list[str],
        local_port: int,
        ready_timeout: float = 30.0,
        require_pq: bool = True,
        secrets_values: list[str] | None = None,
    ) -> None:
        self.argv = list(argv)
        self.local_port = local_port
        self.ready_timeout = ready_timeout
        self.require_pq = require_pq
        self.secrets_values = list(secrets_values or [])
        self._proc: subprocess.Popen | None = None

    def start(self) -> None:
        env = _scrubbed_env()
        assert_no_secrets_in_argv(self.argv, self.secrets_values, env)
        binary = self.argv[0]
        resolved = shutil.which(binary) or (binary if Path(binary).is_file() else None)
        if resolved is None:
            raise TunnelError(f"ssh binary not found: {binary}")
        self.argv[0] = resolved
        if self.require_pq and not ssh_supports_pq(resolved):
            raise TunnelError(f"ssh binary does not advertise {PQ_KEX} (ssh -Q kex)")
        self._proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                detail = b""
                if self._proc.stderr is not None:
                    detail = self._proc.stderr.read() or b""
                raise TunnelError(f"ssh tunnel exited early: {detail.decode('utf-8', 'replace')[-1000:]}")
            try:
                with socket.create_connection(("127.0.0.1", self.local_port), timeout=0.25):
                    return
            except OSError:
                time.sleep(0.1)
        self.close()
        raise TunnelError("timed out waiting for ssh local forward on 127.0.0.1")

    def close(self) -> None:
        if self._proc is not None:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=10)
            self._proc = None

    def __enter__(self) -> SshTunnel:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _require_dir(path: Path, label: str) -> Path:
    resolved = Path(path)
    if not resolved.is_dir():
        raise TunnelError(f"{label} directory not found: {resolved}")
    mode = stat.S_IMODE(resolved.stat().st_mode)
    if mode & 0o077:
        raise TunnelError(f"{label} directory {resolved} must not be group/world accessible (mode {oct(mode)})")
    return resolved


def build_rosenpass_argv(
    *,
    secret_dir: Path,
    peer_public_dir: Path,
    interface: str = "rosenpass0",
    listen_host: str = "127.0.0.1",
    listen_port: int = 9999,
    endpoint_host: str | None = None,
    endpoint_port: int | None = None,
    allowed_ips: str = "127.0.0.1/32",
    rp_binary: str = "rp",
) -> list[str]:
    secret = _require_dir(Path(secret_dir), "rosenpass secret")
    peer = _require_dir(Path(peer_public_dir), "rosenpass peer public")
    argv = [rp_binary, "exchange", str(secret), "dev", interface, "listen", f"{listen_host}:{listen_port}"]
    argv.extend(["peer", str(peer), "allowed-ips", allowed_ips])
    if endpoint_host is not None:
        argv.extend(["endpoint", f"{endpoint_host}:{endpoint_port or listen_port}"])
    return argv


def build_wireguard_config(
    *,
    private_key_file: Path,
    peer_public_key: str,
    peer_endpoint: str,
    allowed_ips: str = "127.0.0.1/32",
    listen_port: int = 10000,
    address: str = "10.66.0.2/32",
) -> str:
    key_file = Path(private_key_file)
    if not peer_public_key.strip() or " " in peer_public_key.strip():
        raise TunnelError("peer public key must be a single base64 token")
    lines = [
        "[Interface]",
        f"PrivateKeyFile = {key_file}",
        f"Address = {address}",
        f"ListenPort = {listen_port}",
        "",
        "[Peer]",
        f"PublicKey = {peer_public_key.strip()}",
        f"Endpoint = {peer_endpoint}",
        f"AllowedIPs = {allowed_ips}",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


class WireGuardRosenpassTunnel:
    def __init__(self, argv: list[str], interface: str = "rosenpass0", ready_timeout: float = 60.0, secrets_values: list[str] | None = None) -> None:
        self.argv = list(argv)
        self.interface = interface
        self.ready_timeout = ready_timeout
        self.secrets_values = list(secrets_values or [])
        self._proc: subprocess.Popen | None = None
        self._tmpdir: tempfile.TemporaryDirectory | None = None
        self.config_path: Path | None = None

    def start(self) -> None:
        env = _scrubbed_env()
        assert_no_secrets_in_argv(self.argv, self.secrets_values, env)
        binary = self.argv[0]
        resolved = shutil.which(binary) or (binary if Path(binary).is_file() else None)
        if resolved is None:
            raise TunnelError(f"rosenpass helper not found: {binary} (Arch/CachyOS: sudo pacman -S rosenpass wireguard-tools)")
        self.argv[0] = resolved
        self._tmpdir = tempfile.TemporaryDirectory(prefix="zeon-wg-")
        self._proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                detail = b""
                if self._proc.stderr is not None:
                    detail = self._proc.stderr.read() or b""
                raise TunnelError(f"rosenpass exited early: {detail.decode('utf-8', 'replace')[-1000:]}")
            if Path(f"/sys/class/net/{self.interface}").exists():
                return
            time.sleep(0.2)
        self.close()
        raise TunnelError(f"timed out waiting for WireGuard interface {self.interface}")

    def write_config(self, config_text: str) -> Path:
        if self._tmpdir is None:
            self._tmpdir = tempfile.TemporaryDirectory(prefix="zeon-wg-")
        path = Path(self._tmpdir.name) / f"{self.interface}.conf"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, config_text.encode("utf-8"))
        finally:
            os.close(fd)
        self.config_path = path
        return path

    def close(self) -> None:
        if self._proc is not None:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=10)
            self._proc = None
        if self.config_path is not None and self.config_path.is_file():
            data = bytearray(self.config_path.read_bytes())
            zeroize_buffer(data)
            self.config_path.unlink(missing_ok=True)
            self.config_path = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    def __enter__(self) -> WireGuardRosenpassTunnel:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
