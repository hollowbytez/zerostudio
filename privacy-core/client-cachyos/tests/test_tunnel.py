import socket
import sys
import threading

import pytest

from zeon_client.errors import TunnelError, ZeonError
from zeon_client.tensor_framing import read_frame, write_frame
from zeon_client.transport import SocketTransport
from zeon_client.tunnel import (
    PQ_KEX,
    SshTunnel,
    WireGuardRosenpassTunnel,
    assert_no_secrets_in_argv,
    build_rosenpass_argv,
    build_ssh_argv,
    build_wireguard_config,
    ssh_supports_pq,
)


def test_ssh_argv_is_pq_strict_and_loopback(tmp_path):
    known = tmp_path / "known_hosts"
    known.write_text("host ssh-ed25519 AAAA\n", encoding="utf-8")
    identity = tmp_path / "id_ed25519"
    identity.write_text("fake-key-file\n", encoding="utf-8")
    argv = build_ssh_argv(host="gpu.example.internal", known_hosts=known, identity_file=identity, user="zeon", local_port=17860, remote_port=7860)
    joined = " ".join(argv)
    assert f"KexAlgorithms={PQ_KEX}" in argv or f"KexAlgorithms={PQ_KEX}" in joined
    assert "-L" in argv and "127.0.0.1:17860:127.0.0.1:7860" in argv
    assert "StrictHostKeyChecking=yes" in joined
    assert f"UserKnownHostsFile={known}" in joined
    assert "BatchMode=yes" in joined
    assert "ForwardAgent=no" in joined
    assert str(identity) in argv
    assert "zeon@gpu.example.internal" in argv


def test_ssh_argv_requires_known_hosts(tmp_path):
    with pytest.raises(TunnelError):
        build_ssh_argv(host="example", known_hosts=tmp_path / "missing")


def test_no_secret_leakage_scanner():
    assert_no_secrets_in_argv(["ssh", "-i", "/keys/id"], ["hunter2-secret"], {"PATH": "/usr/bin"})
    with pytest.raises(TunnelError):
        assert_no_secrets_in_argv(["ssh", "hunter2-secret@example"], ["hunter2-secret"], {})
    with pytest.raises(TunnelError):
        assert_no_secrets_in_argv(["ssh"], ["hunter2-secret"], {"TOKEN": "hunter2-secret"})


def test_ssh_pq_support_matches_installed_openssh():
    if sys.platform.startswith("linux"):
        assert ssh_supports_pq() is True


def test_rosenpass_argv_and_secret_dir_permissions(tmp_path):
    secret = tmp_path / "client.rosenpass-secret"
    public = tmp_path / "server.rosenpass-public"
    secret.mkdir(mode=0o700)
    public.mkdir(mode=0o700)
    argv = build_rosenpass_argv(secret_dir=secret, peer_public_dir=public, listen_host="127.0.0.1", listen_port=9999, endpoint_host="127.0.0.1", endpoint_port=9999)
    assert argv[:2] == ["rp", "exchange"]
    assert str(secret) in argv and str(public) in argv
    assert "listen" in argv and "127.0.0.1:9999" in argv
    assert "endpoint" in argv
    assert "allowed-ips" in argv


def test_rosenpass_rejects_world_accessible_secret_dir(tmp_path):
    secret = tmp_path / "secret"
    public = tmp_path / "public"
    secret.mkdir(mode=0o755)
    public.mkdir(mode=0o700)
    with pytest.raises(TunnelError):
        build_rosenpass_argv(secret_dir=secret, peer_public_dir=public)


def test_wireguard_config_shape():
    config = build_wireguard_config(private_key_file="/root/wg.key", peer_public_key="AAAABase64Key=", peer_endpoint="127.0.0.1:10000")
    assert "[Interface]" in config and "[Peer]" in config
    assert "PrivateKeyFile = /root/wg.key" in config
    assert "PersistentKeepalive = 25" in config


def test_socket_transport_loopback_only_and_echo(tmp_path):
    with pytest.raises(ZeonError):
        SocketTransport("203.0.113.10", 7860)
    server_sock = socket.socket()
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    def serve():
        conn, _addr = server_sock.accept()
        with conn:
            frame = read_frame(conn)
            write_frame(conn, b"reply:" + frame)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    transport = SocketTransport("127.0.0.1", port, timeout=5)
    assert transport.request(b"hello") == b"reply:hello"
    transport.close()
    thread.join(timeout=5)
    server_sock.close()


def test_ssh_tunnel_with_fake_ssh_binary(tmp_path):
    fake = tmp_path / "fake-ssh"
    fake.write_text(
        "#!" + sys.executable + "\n"
        "import socket, time\n"
        "sock = socket.socket()\n"
        "sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "sock.bind(('127.0.0.1', 17999))\n"
        "sock.listen(1)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    tunnel = SshTunnel([str(fake)], local_port=17999, ready_timeout=10, require_pq=False)
    with tunnel:
        with socket.create_connection(("127.0.0.1", 17999), timeout=2):
            pass
    assert tunnel._proc is None


def test_wireguard_tunnel_missing_binary_fails_closed():
    tunnel = WireGuardRosenpassTunnel(["/nonexistent/rp", "exchange"], interface="rosenpass0")
    with pytest.raises(TunnelError):
        tunnel.start()
