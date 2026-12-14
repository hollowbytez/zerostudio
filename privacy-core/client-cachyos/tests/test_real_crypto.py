import numpy as np
import pytest

from zeon_client.crypto_iface import load_crypto_backend
from zeon_client.errors import CryptoCoreUnavailable
from zeon_client.tensor_framing import decode_tensor, encode_tensor
from zeon_client.transport import make_loopback_pair
from zeon_client.zeonp import MSG_TYPES


def test_real_crypto_core_handshake_over_client_channel():
    try:
        loaded = load_crypto_backend()
    except CryptoCoreUnavailable:
        pytest.skip("crypto-core PyO3 module not built in this workspace")
    if loaded.kind != "zeon_crypto":
        pytest.skip(f"real module present is {loaded.kind}, not zeon_crypto")
    assert loaded.module.bucket_len(0) == 256
    assert loaded.module.bucket_len(237) == 512

    def transform(tensor):
        return (tensor * np.float32(2.0)).astype("<f2")

    channel, server = make_loopback_pair(loaded, transform, "real-crypto-party", response_msg_type=MSG_TYPES["RESULT_LATENT"])
    try:
        blob = encode_tensor(np.array([[1.5, -2.0]], dtype="<f2"), dtype="f16")
        response = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], blob, expected_type=MSG_TYPES["RESULT_LATENT"])
        decoded = decode_tensor(response)
        assert decoded.dtype == "f16"
        np.testing.assert_array_equal(decoded.tensor, np.array([[3.0, -4.0]], dtype="<f2"))
        assert server.requests_seen >= 3
    finally:
        channel.close()
        server.close()


def test_real_crypto_core_handshake_over_tcp_socket():
    import secrets
    import socket
    import tempfile
    import threading
    from pathlib import Path

    try:
        loaded = load_crypto_backend()
    except CryptoCoreUnavailable:
        pytest.skip("crypto-core PyO3 module not built in this workspace")
    if loaded.kind != "zeon_crypto":
        pytest.skip(f"real module present is {loaded.kind}, not zeon_crypto")
    from zeon_client.tensor_framing import read_frame, write_frame
    from zeon_client.transport import FakeResponderServer, SocketTransport, ZeonCryptoChannel

    module = loaded.module
    with tempfile.TemporaryDirectory() as raw_dir:
        base = Path(raw_dir)
        client_vault = module.Vault.create(str(base / "c.vault"), secrets.token_bytes(24), (19456, 2, 1))
        server_vault = module.Vault.create(str(base / "s.vault"), secrets.token_bytes(24), (19456, 2, 1))
        server = FakeResponderServer(module, server_vault, client_vault.fingerprint(), lambda tensor: (tensor * np.float32(2)).astype("<f2"), endpoint_id="tcp-server", response_msg_type=MSG_TYPES["RESULT_LATENT"])
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve():
            conn, _addr = listener.accept()
            with conn:
                while True:
                    try:
                        frame = read_frame(conn)
                    except Exception:
                        return
                    write_frame(conn, server.request(frame))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        raw = SocketTransport("127.0.0.1", port, timeout=10, endpoint_id="tcp-client")
        channel = ZeonCryptoChannel(module, raw, client_vault, server_vault.fingerprint(), endpoint_id="tcp-client")
        try:
            blob = encode_tensor(np.array([[1.0, 2.0]], dtype="<f2"), dtype="f16")
            response = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], blob, expected_type=MSG_TYPES["RESULT_LATENT"])
            np.testing.assert_array_equal(decode_tensor(response).tensor, np.array([[2.0, 4.0]], dtype="<f2"))
        finally:
            channel.close()
            server.close()
            listener.close()
            thread.join(timeout=5)


def test_real_crypto_core_rejects_tampered_frame():
    try:
        loaded = load_crypto_backend()
    except CryptoCoreUnavailable:
        pytest.skip("crypto-core PyO3 module not built in this workspace")
    if loaded.kind != "zeon_crypto":
        pytest.skip(f"real module present is {loaded.kind}, not zeon_crypto")
    channel, server = make_loopback_pair(loaded, lambda tensor: tensor, "tamper-party", response_msg_type=MSG_TYPES["RESULT_LATENT"])
    try:
        blob = encode_tensor(np.ones((2, 2), dtype="<f2"), dtype="f16")
        channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], blob, expected_type=MSG_TYPES["RESULT_LATENT"])
        frame = channel.establish().seal(MSG_TYPES["TENSOR_CONDITION"], blob)
        tampered = bytearray(frame)
        tampered[-1] ^= 0x01
        with pytest.raises(Exception):
            channel.transport.request(bytes(tampered))
    finally:
        channel.close()
        server.close()
