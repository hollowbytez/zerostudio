import socket
import struct
import threading

import numpy as np
import pytest

zeon_core = pytest.importorskip("zeon_core")

from zeon_client.transport import SocketTransport, ZeonCoreChannel
from zeon_client.zeonp import MSG_TYPES
from zeonp_test_helpers import parse_wire_frames, start_worker_server, stop_worker_server, tensor_blob

MARKER = b"SECRET-PROMPT-MARKER-9f27ac41"
MANIFEST = b"mitm-manifest-bytes"


def _read_exact(connection, count):
    chunks = bytearray()
    while len(chunks) < count:
        piece = connection.recv(count - len(chunks))
        if not piece:
            raise ConnectionError("proxy peer closed")
        chunks.extend(piece)
    return bytes(chunks)


def _read_frame(connection):
    (size,) = struct.unpack("<Q", _read_exact(connection, 8))
    return _read_exact(connection, size) if size else b""


def _send_frame(connection, payload):
    connection.sendall(struct.pack("<Q", len(payload)) + payload)


class MitmProxy(threading.Thread):
    def __init__(self, server_port, tamper_c2s=None, tamper_s2c=None):
        super().__init__(daemon=True)
        self.server_port = server_port
        self.tamper_c2s = tamper_c2s
        self.tamper_s2c = tamper_s2c
        self.captured: list[tuple[str, bytes]] = []
        self._lock = threading.Lock()
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self._stopped = False

    def _forward(self, source, destination, direction, tamper):
        index = 0
        try:
            while True:
                frame = _read_frame(source)
                with self._lock:
                    self.captured.append((direction, frame))
                outgoing = tamper(index, frame) if tamper is not None else [frame]
                index += 1
                if outgoing is None:
                    continue
                for item in outgoing:
                    _send_frame(destination, item)
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def run(self):
        self.listener.settimeout(30)
        try:
            client_sock, _addr = self.listener.accept()
        except OSError:
            return
        server_sock = socket.create_connection(("127.0.0.1", self.server_port), timeout=10)
        to_server = threading.Thread(target=self._forward, args=(client_sock, server_sock, "c2s", self.tamper_c2s), daemon=True)
        to_client = threading.Thread(target=self._forward, args=(server_sock, client_sock, "s2c", self.tamper_s2c), daemon=True)
        to_server.start()
        to_client.start()
        to_server.join(timeout=120)
        to_client.join(timeout=5)
        for sock in (client_sock, server_sock):
            try:
                sock.close()
            except OSError:
                pass

    def stop(self):
        self._stopped = True
        try:
            self.listener.close()
        except OSError:
            pass

    def captured_stream(self, direction=None):
        with self._lock:
            if direction is None:
                return b"".join(frame for _d, frame in self.captured)
            return b"".join(frame for d, frame in self.captured if d == direction)

    def captured_frames(self, direction=None):
        with self._lock:
            return [frame for d, frame in self.captured if direction is None or d == direction]


def _transform(tensor, dtype, flags):
    return (np.asarray(tensor) * np.float32(2.0)).astype("<f2"), "f16", flags


def _make_client_channel(client, job_client, proxy_port, chaff_every=0):
    transport = SocketTransport("127.0.0.1", proxy_port, timeout=20, endpoint_id="mitm-client")
    return ZeonCoreChannel(client, job_client, transport, endpoint_id="mitm-client", mode="A", chaff_every=chaff_every)


def test_live_tcp_mitm_no_plaintext_bucket_sizes_and_chaff():
    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform, chaff_every=1)
    proxy = MitmProxy(server.bound_address[1])
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port, chaff_every=1)
    try:
        ack = channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
        import json as _json

        assert _json.loads(ack.decode())["accepted"] is True
        marker_data = (MARKER + b"\x00" * 64)[:64]
        blob = tensor_blob(1, (32,), marker_data)
        response = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], blob, expected_type=MSG_TYPES["TENSOR_LATENT"])
        assert len(response) > 96
        small = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (1,), b"\x00\x3c"), expected_type=MSG_TYPES["TENSOR_LATENT"])
        large = channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (75,), b"\x11" * 150), expected_type=MSG_TYPES["TENSOR_LATENT"])
        assert len(small) > 0 and len(large) > 0
        captured = proxy.captured_stream()
        assert MARKER not in captured
        assert marker_data[:16] not in captured
        job_id = bytes.fromhex("22" * 16)
        assert job_id not in captured
        c2s_frames = parse_wire_frames(b"".join(struct.pack("<Q", len(f)) + f for f in proxy.captured_frames("c2s")))
        cond_lengths = [size for mtype, size, _f in c2s_frames if mtype == MSG_TYPES["TENSOR_CONDITION"]]
        assert cond_lengths, "no tensor frames captured"
        assert len(set(cond_lengths)) == 1, cond_lengths
        all_types = [mtype for mtype, _s, _f in parse_wire_frames(b"".join(struct.pack("<Q", len(f)) + f for f in proxy.captured_frames()))]
        assert MSG_TYPES["CHAFF"] in all_types
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)


def test_mitm_bitflip_response_aborts_with_aead_code():
    def tamper(_index, frame):
        if len(frame) > 20 and frame[5] == MSG_TYPES["TENSOR_LATENT"]:
            bad = bytearray(frame)
            bad[-1] ^= 0x01
            return [bytes(bad)]
        return [frame]

    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform)
    proxy = MitmProxy(server.bound_address[1], tamper_s2c=tamper)
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port)
    try:
        channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
        with pytest.raises(Exception) as excinfo:
            channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (2,), b"\x00\x3c\x00\x40"), expected_type=MSG_TYPES["TENSOR_LATENT"])
        assert getattr(excinfo.value, "code", None) == 0x1008
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)


def test_mitm_replay_response_aborts_with_seq_code():
    def tamper(_index, frame):
        if len(frame) > 20 and frame[5] == MSG_TYPES["TENSOR_LATENT"]:
            return [frame, frame]
        return [frame]

    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform)
    proxy = MitmProxy(server.bound_address[1], tamper_s2c=tamper)
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port)
    try:
        channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
        channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (2,), b"\x00\x3c\x00\x40"), expected_type=MSG_TYPES["TENSOR_LATENT"])
        with pytest.raises(Exception) as excinfo:
            channel.request_payload(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (2,), b"\x00\x3c\x00\x40"), expected_type=MSG_TYPES["TENSOR_LATENT"])
        assert getattr(excinfo.value, "code", None) == 0x1006
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)


def test_mitm_reorder_client_frames_aborts_session():
    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform)
    proxy = MitmProxy(server.bound_address[1])
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port)
    try:
        channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
        session = channel.establish()
        first = bytes(session.seal(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (2,), b"\x00\x3c\x00\x40")))
        second = bytes(session.seal(MSG_TYPES["TENSOR_CONDITION"], tensor_blob(1, (2,), b"\x00\x3c\x00\x40")))
        transport = channel.transport
        sock = transport._connect()
        sock.sendall(struct.pack("<Q", len(second)) + second + struct.pack("<Q", len(first)) + first)
        with pytest.raises(Exception):
            (size,) = struct.unpack("<Q", _read_exact(sock, 8))
            if size:
                _read_exact(sock, size)
            session.inbound(b"")
            raise AssertionError("reordered frames were accepted")
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)


def test_mitm_frodokem_strip_aborts_handshake():
    def tamper(_index, frame):
        if len(frame) > 64 and frame[5] == MSG_TYPES["HELLO_CLIENT"]:
            start = 64 + 32 + 1568
            end = start + 21520
            stripped = frame[:start] + frame[end:]
            return [stripped]
        return [frame]

    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform)
    proxy = MitmProxy(server.bound_address[1], tamper_c2s=tamper)
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port)
    try:
        with pytest.raises(Exception):
            channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)


def test_mitm_slh_dsa_strip_aborts_with_handshake_code():
    def tamper(_index, frame):
        if len(frame) > 64 and frame[5] == MSG_TYPES["HELLO_SERVER"]:
            return [frame[:len(frame) - 29792]]
        return [frame]

    server, thread, client, job_client = start_worker_server("A", manifest=MANIFEST, transform=_transform)
    proxy = MitmProxy(server.bound_address[1], tamper_s2c=tamper)
    proxy.start()
    channel = _make_client_channel(client, job_client, proxy.port)
    try:
        with pytest.raises(Exception) as excinfo:
            channel.request_payload(MSG_TYPES["JOB_MANIFEST"], MANIFEST, expected_type=MSG_TYPES["MANIFEST_ACK"])
        assert getattr(excinfo.value, "code", None) == 0x101C
    finally:
        channel.close()
        proxy.stop()
        stop_worker_server(server, thread)
        proxy.join(timeout=5)
