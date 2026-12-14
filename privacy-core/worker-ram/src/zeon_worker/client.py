import argparse
import hashlib
import json
import socket
import struct
from pathlib import Path
from collections.abc import Callable

from .server import normalize_loopback_host

MSG_CHAFF = 0xFF


def _read_exact(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        piece = connection.recv(count - len(chunks))
        if not piece:
            raise ConnectionError("worker closed connection")
        chunks.extend(piece)
    return bytes(chunks)


def _send_frame(connection: socket.socket, payload: bytes) -> bytes:
    connection.sendall(struct.pack("<Q", len(payload)) + payload)
    (size,) = struct.unpack("<Q", _read_exact(connection, 8))
    if size > 2 * 1024 * 1024:
        raise ConnectionError("worker response exceeds maximum size")
    return _read_exact(connection, size) if size else b""


class ZeonPConnection:
    def __init__(self, connection: socket.socket, session: object, chaff_every: int = 0) -> None:
        self._sock = connection
        self.session = session
        self._chaff_every = int(chaff_every or 0)

    def _next_app_message(self):
        while True:
            item = self.session.next_inbound()
            if item is None:
                return None
            if int(item[0]) == MSG_CHAFF:
                continue
            return int(item[0]), bytes(item[1])

    def request_payload(self, msg_type: int, payload: bytes, expected_type: int | None = None) -> bytes:
        frames = [bytes(self.session.seal(int(msg_type), bytes(payload)))]
        while True:
            nxt = self.session.next_outgoing()
            if nxt is None:
                break
            frames.append(bytes(nxt))
        if self._chaff_every:
            take = getattr(self.session, "take_chaff", None)
            if callable(take):
                chaff = take()
                if chaff:
                    frames.append(bytes(chaff))
        for frame in frames:
            response = _send_frame(self._sock, frame)
            if response:
                self.session.inbound(response)
        message = self._next_app_message()
        polls = 0
        while message is None and polls < 64:
            polls += 1
            response = _send_frame(self._sock, b"")
            if not response:
                break
            self.session.inbound(response)
            message = self._next_app_message()
        if message is None:
            raise ConnectionError("worker returned no application response")
        if expected_type is not None and message[0] != int(expected_type):
            raise ConnectionError(f"unexpected response msg_type {message[0]}")
        return message[1]

    def close(self) -> None:
        close = getattr(self.session, "close", None)
        if callable(close):
            close()
        self._sock.close()


def zeonp_connect(
    host: str,
    port: int,
    client_instance: object,
    job_context_json: bytes,
    *,
    mode: str = "A",
    timeout: float = 120.0,
    chaff_every: int = 0,
    attestation_gate: Callable[[bytes], bool] | None = None,
) -> ZeonPConnection:
    resolved = normalize_loopback_host(host)
    connection = socket.create_connection((resolved, int(port)), timeout=timeout)
    connection.settimeout(timeout)
    session = client_instance.client_session(bytes(job_context_json))
    if chaff_every:
        setter = getattr(session, "set_chaff_every", None)
        if callable(setter):
            setter(int(chaff_every))
    attested = False
    for _round in range(64):
        if mode.upper() == "C" and not attested:
            evidence = session.pending_attestation()
            if evidence is not None:
                if attestation_gate is None or not attestation_gate(bytes(evidence)):
                    session.attest_reject()
                    connection.close()
                    raise ConnectionError("mode C attestation rejected before FINISHED_CLIENT")
                session.attest_ok(hashlib.sha512(bytes(evidence)).hexdigest())
                attested = True
        outgoing = session.next_outgoing()
        if outgoing is None:
            if session.state() == "ESTABLISHED":
                break
            response = _send_frame(connection, b"")
            if not response:
                break
            session.inbound(response)
            continue
        response = _send_frame(connection, bytes(outgoing))
        if response:
            session.inbound(response)
    if session.state() != "ESTABLISHED":
        state = session.state()
        connection.close()
        raise ConnectionError(f"ZEONP handshake did not reach ESTABLISHED (state={state})")
    return ZeonPConnection(connection, session, chaff_every=chaff_every)


def request_zeonp(
    host: str,
    port: int,
    client_instance: object,
    job_context_json: bytes,
    msg_type: int,
    payload: bytes,
    expected_type: int | None = None,
    *,
    mode: str = "A",
    timeout: float = 120.0,
) -> bytes:
    connection = zeonp_connect(host, port, client_instance, job_context_json, mode=mode, timeout=timeout)
    try:
        return connection.request_payload(msg_type, payload, expected_type=expected_type)
    finally:
        connection.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zeon ZEONP loopback attestation probe")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=17431)
    parser.add_argument("--client-config", required=True)
    parser.add_argument("--client-vault", required=True)
    parser.add_argument("--vault-password-file", required=True)
    parser.add_argument("--job-context-file", required=True)
    parser.add_argument("--vault-keyfile", default=None)
    args = parser.parse_args(argv)
    import zeon_core

    client = zeon_core.Client(Path(args.client_config).read_bytes())
    password = Path(args.vault_password_file).read_bytes()
    vault = Path(args.client_vault).read_bytes()
    if args.vault_keyfile:
        client.unlock_vault_with_keyfile(password, vault, Path(args.vault_keyfile).read_bytes())
    else:
        client.unlock_vault(password, vault)
    job_context = Path(args.job_context_file).read_bytes()
    evidence_seen: list[bytes] = []

    def gate(evidence: bytes) -> bool:
        evidence_seen.append(evidence)
        return False

    try:
        connection = zeonp_connect(
            normalize_loopback_host(args.host),
            int(args.port),
            client,
            job_context,
            mode="C",
            attestation_gate=gate,
        )
    except Exception as exc:
        summary = {"established": False, "error": str(exc), "evidence_sha512": hashlib.sha512(evidence_seen[0]).hexdigest() if evidence_seen else None}
        print(json.dumps(summary, sort_keys=True))
        return 1
    print(json.dumps({"established": connection.session.state() == "ESTABLISHED"}, sort_keys=True))
    connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
