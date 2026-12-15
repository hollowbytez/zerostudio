from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
import socket
import struct
import tempfile
import time
from pathlib import Path
from typing import Protocol
from collections.abc import Callable

import numpy as np

from .crypto_iface import CryptoBackend
from .errors import AttestationError, ZeonError
from .memory import zeroize_buffer
from .tensor_framing import MAX_PAYLOAD, DecodedTensor, decode_tensor, encode_tensor, read_exact
from .zeonp import FLAG_CONTINUOUS, MSG_TYPES

_VAULT_PARAMS = (19456, 2, 1)


class RawTransport(Protocol):
    endpoint_id: str

    def request(self, payload: bytes) -> bytes: ...

    def close(self) -> None: ...


class SecureChannel(Protocol):
    endpoint_id: str

    def request_payload(self, msg_type: int, payload: bytes, expected_type: int | None = None) -> bytes: ...

    def close(self) -> None: ...


def require_loopback(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ZeonError(f"endpoint host must be a loopback IP literal, got {host!r}") from exc
    if not address.is_loopback:
        raise ZeonError(f"endpoint host must bind to 127.0.0.1, got {host!r}")
    return "127.0.0.1" if address.version == 4 else "::1"


class SocketTransport:
    def __init__(self, host: str, port: int, timeout: float = 120.0, endpoint_id: str | None = None) -> None:
        self.host = require_loopback(host)
        if not 1 <= port <= 65535:
            raise ValueError("port out of range")
        self.port = port
        self.timeout = timeout
        self.endpoint_id = endpoint_id or f"socket:{self.host}:{port}"
        self._sock: socket.socket | None = None

    def _connect(self) -> socket.socket:
        if self._sock is None:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self._sock.settimeout(self.timeout)
        return self._sock

    def request(self, payload: bytes) -> bytes:
        sock = self._connect()
        try:
            sock.sendall(struct.pack("<Q", len(payload)) + payload)
            (size,) = struct.unpack("<Q", read_exact(sock, 8))
            if size > MAX_PAYLOAD + 4096:
                raise ZeonError("response exceeds maximum size")
            return read_exact(sock, size)
        except (OSError, ZeonError):
            self.close()
            raise

    def send_only(self, payload: bytes) -> None:
        sock = self._connect()
        try:
            sock.sendall(struct.pack("<Q", len(payload)) + payload)
        except OSError:
            self.close()
            raise

    def recv_only(self) -> bytes:
        sock = self._connect()
        try:
            (size,) = struct.unpack("<Q", read_exact(sock, 8))
            if size > MAX_PAYLOAD + 4096:
                raise ZeonError("response exceeds maximum size")
            return read_exact(sock, size)
        except (OSError, ZeonError):
            self.close()
            raise

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


class LoopbackTransport:
    def __init__(self, handler: Callable[[bytes], bytes], endpoint_id: str = "loopback") -> None:
        self.handler = handler
        self.endpoint_id = endpoint_id
        self.requests: list[bytes] = []

    def request(self, payload: bytes) -> bytes:
        self.requests.append(bytes(payload))
        return self.handler(bytes(payload))

    def close(self) -> None:
        pass


def request_tensor(channel: SecureChannel, tensor: np.ndarray, dtype: str, msg_type: int, expected_type: int, flags: int = FLAG_CONTINUOUS) -> DecodedTensor:
    blob = bytearray(encode_tensor(np.asarray(tensor), dtype=dtype, flags=flags))
    try:
        response = channel.request_payload(msg_type, bytes(blob), expected_type=expected_type)
    finally:
        zeroize_buffer(blob)
    decoded = decode_tensor(response)
    if decoded.dtype != dtype.lower():
        raise ZeonError(f"response dtype {decoded.dtype!r} does not match expected {dtype!r} (NO_CONVERT)")
    return decoded


class ZeonCryptoChannel:
    def __init__(self, module: object, transport: RawTransport, client_vault: object, peer_fingerprint: bytes, endpoint_id: str | None = None) -> None:
        self.module = module
        self.transport = transport
        self.client_vault = client_vault
        self.peer_fingerprint = bytes(peer_fingerprint)
        self.endpoint_id = endpoint_id or getattr(transport, "endpoint_id", "unknown")
        self._session: object | None = None
        self._keepalive: list[object] = []

    def establish(self) -> object:
        if self._session is not None:
            return self._session
        initiator = self.module.Initiator(self.client_vault, self.peer_fingerprint)
        msg1 = initiator.start()
        msg2 = self.transport.request(msg1)
        msg3 = initiator.accept(msg2)
        msg4 = self.transport.request(msg3)
        self._session = initiator.finish(msg4)
        return self._session

    def request_payload(self, msg_type: int, payload: bytes, expected_type: int | None = None) -> bytes:
        session = self.establish()
        frame = session.seal(msg_type, bytes(payload))
        response = self.transport.request(frame)
        opened = session.open(response)
        got_type = int(opened[0])
        body = bytes(opened[1])
        if expected_type is not None and got_type != expected_type:
            raise ZeonError(f"unexpected response msg_type {got_type}")
        return body

    def close(self) -> None:
        self._session = None
        close = getattr(self.transport, "close", None)
        if callable(close):
            close()


class ZeonCoreChannel:
    def __init__(self, client_instance: object, job_context_json: bytes | None, transport: RawTransport, endpoint_id: str | None = None, attestation_gate: Callable[[bytes], bool] | None = None, mode: str | None = None, shared_job: dict | None = None, chaff_every: int = 0, provider_manifests: list[dict] | None = None, shaping_tick_ms: int = 0) -> None:
        self.client_instance = client_instance
        self.job_context_json = bytes(job_context_json) if job_context_json is not None else None
        self.transport = transport
        self.endpoint_id = endpoint_id or getattr(transport, "endpoint_id", "unknown")
        self.attestation_gate = attestation_gate
        self._mode = (mode or "A").upper()
        self._shared_job = shared_job
        self._chaff_every = int(chaff_every or 0)
        self._provider_manifests = provider_manifests
        self._shaping_tick_ms = int(shaping_tick_ms or 0)
        self._manifest: bytes | None = None
        self._session: object | None = None
        self._attested = False

    def set_manifest(self, manifest: bytes) -> None:
        self._manifest = bytes(manifest)

    def _build_job_context(self) -> bytes:
        manifest = self._manifest or b'{"protocol":"ZEONP1/1-loopback"}'
        while True:
            job_id = secrets.token_bytes(16)
            if job_id != b"\x00" * 16:
                break
        job_obj = {"job_id": job_id.hex(), "mode": self._mode, "manifest_sha512": hashlib.sha512(manifest).hexdigest()}
        if self._provider_manifests is not None and len(self._provider_manifests) == 2:
            job_obj["provider_a"] = self._provider_manifests[0]
            job_obj["provider_b"] = self._provider_manifests[1]
        data = json.dumps(job_obj).encode("utf-8")
        if self._shared_job is not None:
            self._shared_job["job_context_json"] = data
        return data

    def establish(self) -> object:
        if self._session is not None:
            return self._session
        session = self.client_instance.client_session(self.job_context_json or self._build_job_context())
        if self._chaff_every:
            setter = getattr(session, "set_chaff_every", None)
            if callable(setter):
                setter(self._chaff_every)
        if self._shaping_tick_ms:
            setter = getattr(session, "set_shaping", None)
            if callable(setter):
                setter(self._shaping_tick_ms)
        self._session = session
        for _round in range(32):
            evidence = session.pending_attestation()
            if evidence is not None and not self._attested:
                digest = hashlib.sha512(bytes(evidence)).hexdigest()
                if self.attestation_gate is None or not self.attestation_gate(bytes(evidence)):
                    session.attest_reject()
                    raise AttestationError("attestation-reject", "Mode C evidence rejected before FINISHED_CLIENT")
                session.attest_ok(digest)
                self._attested = True
            outgoing = session.next_outgoing()
            if outgoing is None:
                if session.state() == "ESTABLISHED":
                    break
                polled = self.transport.request(b"")
                if not polled:
                    break
                session.inbound(bytes(polled))
                continue
            session.inbound(self.transport.request(bytes(outgoing)))
        else:
            raise ZeonError("zeon_core handshake did not converge")
        if session.state() != "ESTABLISHED":
            raise ZeonError(f"zeon_core handshake did not reach ESTABLISHED (state={session.state()})")
        return session

    def _next_app_message(self, session: object) -> tuple[int, bytes] | None:
        while True:
            item = session.next_inbound()
            if item is None:
                return None
            got_type = int(item[0])
            if got_type == MSG_TYPES["CHAFF"]:
                continue
            return got_type, bytes(item[1])

    def _request_payload_shaped(self, session: object, msg_type: int, payload: bytes, expected_type: int | None) -> bytes:
        session.queue_shaped(msg_type, bytes(payload))
        for _ in range(4096):
            frame = session.pump_tick()
            if frame is None:
                time.sleep(self._shaping_tick_ms / 1000.0)
                continue
            resp = self.transport.request(bytes(frame))
            if resp:
                session.inbound(bytes(resp))
            message = self._next_app_message(session)
            if message is not None:
                got_type, body = message
                if expected_type is not None and got_type != expected_type:
                    raise ZeonError(f"unexpected response msg_type {got_type}")
                return body
        raise ZeonError("zeon_core shaped channel: no application response from peer within pump budget")

    def send_payload(self, msg_type: int, payload: bytes) -> None:
        session = self.establish()
        send_only = getattr(self.transport, "send_only", None)
        if not callable(send_only):
            raise ZeonError("zeon_core channel: fire-and-forget send requires a real socket transport")
        frames = [bytes(session.seal(msg_type, bytes(payload)))]
        while True:
            nxt = session.next_outgoing()
            if nxt is None:
                break
            frames.append(bytes(nxt))
        for frame in frames:
            send_only(bytes(frame))

    def recv_payload(self, expected_type: int | None = None) -> bytes:
        session = self.establish()
        message = self._next_app_message(session)
        polls = 0
        while message is None and polls < 4096:
            polls += 1
            resp = self.transport.request(b"")
            if not resp:
                break
            session.inbound(bytes(resp))
            message = self._next_app_message(session)
        if message is None:
            raise ZeonError("zeon_core channel: no application response from peer")
        got_type, body = message
        if expected_type is not None and got_type != expected_type:
            raise ZeonError(f"unexpected response msg_type {got_type}")
        return body

    def request_payload(self, msg_type: int, payload: bytes, expected_type: int | None = None) -> bytes:
        session = self.establish()
        if self._shaping_tick_ms:
            return self._request_payload_shaped(session, msg_type, payload, expected_type)
        frames = [bytes(session.seal(msg_type, bytes(payload)))]
        while True:
            nxt = session.next_outgoing()
            if nxt is None:
                break
            frames.append(bytes(nxt))
        if self._chaff_every:
            take = getattr(session, "take_chaff", None)
            if callable(take):
                chaff = take()
                if chaff:
                    frames.append(bytes(chaff))
        responses: list[bytes] = []
        for frame in frames:
            resp = self.transport.request(frame)
            if resp:
                responses.append(bytes(resp))
        for resp in responses:
            session.inbound(resp)
        message = self._next_app_message(session)
        polls = 0
        while message is None and polls < 64:
            polls += 1
            resp = self.transport.request(b"")
            if not resp:
                break
            session.inbound(bytes(resp))
            message = self._next_app_message(session)
        if message is None:
            raise ZeonError("zeon_core channel: no application response from peer")
        got_type, body = message
        if expected_type is not None and got_type != expected_type:
            raise ZeonError(f"unexpected response msg_type {got_type}")
        return body

    def close(self) -> None:
        if self._session is not None:
            close = getattr(self._session, "close", None)
            if callable(close):
                close()
            self._session = None
        close_transport = getattr(self.transport, "close", None)
        if callable(close_transport):
            close_transport()


class FakeResponderServer:
    def __init__(self, module: object, server_vault: object, client_fingerprint: bytes, transform: Callable[[np.ndarray], np.ndarray], endpoint_id: str = "fake-responder-server", response_msg_type: int = MSG_TYPES["RESULT_LATENT"], suite: int = 1) -> None:
        self.module = module
        self.server_vault = server_vault
        self.client_fingerprint = bytes(client_fingerprint)
        self.transform = transform
        self.endpoint_id = endpoint_id
        self.response_msg_type = response_msg_type
        self.suite = suite
        self._stage = 0
        self._responder: object | None = None
        self._session: object | None = None
        self._keepalive: list[object] = []
        self.requests_seen = 0

    def request(self, payload: bytes) -> bytes:
        self.requests_seen += 1
        if self._stage == 0:
            self._responder = self.module.Responder(self.server_vault, self.client_fingerprint, self.suite)
            self._stage = 1
            return self._responder.respond(payload)
        if self._stage == 1:
            msg4 = self._responder.accept(payload)
            self._session = self._responder.finish()
            self._stage = 2
            return msg4
        opened = self._session.open(payload)
        msg_type = int(opened[0])
        body = bytes(opened[1])
        if msg_type == MSG_TYPES["JOB_MANIFEST"]:
            ack = json.dumps({"manifest_sha512": hashlib.sha512(body).hexdigest(), "accepted": True, "error_code": 0}).encode("utf-8")
            return self._session.seal(MSG_TYPES["MANIFEST_ACK"], ack)
        decoded = decode_tensor(body)
        output = self.transform(decoded.tensor)
        blob = bytearray(encode_tensor(np.asarray(output), dtype=decoded.dtype, flags=decoded.flags))
        try:
            return self._session.seal(self.response_msg_type, bytes(blob))
        finally:
            zeroize_buffer(blob)

    def close(self) -> None:
        self._session = None
        self._responder = None
        wipe = getattr(self.server_vault, "wipe", None)
        if callable(wipe):
            wipe()


class ZeonCoreLoopbackServer:
    def __init__(self, worker_instance: object, shared_job: dict, transform: Callable[[np.ndarray], np.ndarray], endpoint_id: str = "zeon-core-loopback", response_msg_type: int = MSG_TYPES["RESULT_LATENT"], mode: str = "A", chaff_every: int = 0, shaping_tick_ms: int = 0) -> None:
        self._worker = worker_instance
        self._shared_job = shared_job
        self.transform = transform
        self.endpoint_id = endpoint_id
        self.response_msg_type = response_msg_type
        self._mode = (mode or "A").upper()
        self._chaff_every = int(chaff_every or 0)
        self._shaping_tick_ms = int(shaping_tick_ms or 0)
        self._session: object | None = None
        self._queue: list[bytes] = []
        self.requests_seen = 0

    def _ensure_session(self) -> object:
        if self._session is not None:
            return self._session
        job_json = self._shared_job.get("job_context_json")
        if not job_json:
            raise ZeonError("zeon_core loopback server: client job context not yet available")
        session = self._worker.worker_session(job_json)
        if self._chaff_every:
            setter = getattr(session, "set_chaff_every", None)
            if callable(setter):
                setter(self._chaff_every)
        if self._shaping_tick_ms:
            setter = getattr(session, "set_shaping", None)
            if callable(setter):
                setter(self._shaping_tick_ms)
        if self._mode == "C":
            session.set_attestation_evidence(b"zeon-loopback-attestation-evidence")
        self._session = session
        return session

    def _drain_outgoing(self) -> None:
        while True:
            frame = self._session.next_outgoing()
            if frame is None:
                return
            self._queue.append(bytes(frame))

    def request(self, payload: bytes) -> bytes:
        self.requests_seen += 1
        session = self._ensure_session()
        if payload:
            session.inbound(bytes(payload))
        self._drain_outgoing()
        while True:
            item = session.next_inbound()
            if item is None:
                break
            msg_type = int(item[0])
            body = bytes(item[1])
            if msg_type == MSG_TYPES["CHAFF"]:
                continue
            if msg_type == MSG_TYPES["KEY_RELEASE"]:
                continue
            if msg_type == MSG_TYPES["JOB_MANIFEST"]:
                ack = json.dumps({"manifest_sha512": hashlib.sha512(body).hexdigest(), "accepted": True, "error_code": 0}).encode("utf-8")
                if self._shaping_tick_ms:
                    session.queue_shaped(MSG_TYPES["MANIFEST_ACK"], ack)
                else:
                    self._queue.append(bytes(session.seal(MSG_TYPES["MANIFEST_ACK"], ack)))
            else:
                decoded = decode_tensor(body)
                output = self.transform(decoded.tensor)
                blob = bytearray(encode_tensor(np.asarray(output), dtype=decoded.dtype, flags=decoded.flags))
                try:
                    if self._shaping_tick_ms:
                        session.queue_shaped(self.response_msg_type, bytes(blob))
                    else:
                        self._queue.append(bytes(session.seal(self.response_msg_type, bytes(blob))))
                finally:
                    zeroize_buffer(blob)
            self._drain_outgoing()
        if self._shaping_tick_ms:
            frame = session.pump_tick()
            if frame is not None:
                self._queue.append(bytes(frame))
        return self._queue.pop(0) if self._queue else b""

    def close(self) -> None:
        if self._session is not None:
            close = getattr(self._session, "close", None)
            if callable(close):
                close()
            self._session = None


def _fresh_identity(module: object) -> dict:
    x_seed, m_seed = module.identity_seeds_generate()
    slh_pk, slh_sk = module.slh_identity_generate()
    x_pk, m_pk, slh_pk2 = module.identity_publics_all(x_seed, m_seed, slh_sk)
    assert slh_pk2 == slh_pk
    return {"x_seed": x_seed, "m_seed": m_seed, "slh_sk": slh_sk, "x_pk": x_pk, "m_pk": m_pk, "slh_pk": slh_pk}


def _zeon_core_party(module: object, role: str, node_id: str, peer_role: str, peer_id: str, peer_identity: dict, provider_hash: str, tee_hash: str | None, identity: dict) -> object:
    password = secrets.token_bytes(32)
    vault = module.vault_create(password, 1)
    entries = []
    for alg, secret in (("x25519-static-seed", identity["x_seed"]), ("mldsa87-seed", identity["m_seed"]), ("slh-dsa-shake256s-secret", identity["slh_sk"])):
        entries.append(json.loads(bytes(module.vault_wrap_entry(password, vault, alg, "main", secret)).decode("utf-8")))
    config = {
        "role": role,
        "node_id": node_id,
        "own_provider_manifest_sha512": provider_hash,
        "own_tee_policy_sha512": tee_hash,
        "peer": {
            "peer_id": peer_id,
            "role": peer_role,
            "x25519_static_pk": bytes(peer_identity["x_pk"]).hex(),
            "mldsa87_pk": bytes(peer_identity["m_pk"]).hex(),
            "slh_dsa_pk": bytes(peer_identity["slh_pk"]).hex(),
            "provider_manifest_sha512": provider_hash,
            "tee_policy_sha512": tee_hash,
            "allowed_modes": ["A", "B", "C", "HAYSTACK", "MODE_B3"],
        },
        "identity_entries": entries,
    }
    cls = module.Client if role in ("client", "server0") else module.Worker
    instance = cls(json.dumps(config).encode("utf-8"))
    instance.unlock_vault(password, vault)
    return instance


def _zeon_core_loopback_pair(module: object, transform: Callable[[np.ndarray], np.ndarray], endpoint_id: str, response_msg_type: int, mode: str, chaff_every: int = 0, provider_manifests: list[dict] | None = None, shaping_tick_ms: int = 0) -> tuple[SecureChannel, object]:
    mode = (mode or "A").upper()
    if mode in ("B", "MODE_B3", "B3"):
        init_role, resp_role = "server0", "server1"
        init_id, resp_id = "server-0", "server-1"
    else:
        init_role, resp_role = "client", "worker"
        init_id, resp_id = "client-1", "worker-1"
    init_identity = _fresh_identity(module)
    resp_identity = _fresh_identity(module)
    provider_hash = hashlib.sha512(b"zeon-loopback-provider").hexdigest()
    tee_hash = hashlib.sha512(b"zeon-loopback-tee-policy").hexdigest() if mode == "C" else None
    initiator = _zeon_core_party(module, init_role, init_id, resp_role, resp_id, resp_identity, provider_hash, tee_hash, init_identity)
    responder = _zeon_core_party(module, resp_role, resp_id, init_role, init_id, init_identity, provider_hash, tee_hash, resp_identity)
    shared_job: dict = {}
    server = ZeonCoreLoopbackServer(responder, shared_job, transform, endpoint_id=endpoint_id, response_msg_type=response_msg_type, mode=mode, chaff_every=chaff_every, shaping_tick_ms=shaping_tick_ms)
    gate = (lambda _evidence: True) if mode == "C" else None
    channel = ZeonCoreChannel(initiator, None, server, endpoint_id=endpoint_id, attestation_gate=gate, mode=mode, shared_job=shared_job, chaff_every=chaff_every, provider_manifests=provider_manifests, shaping_tick_ms=shaping_tick_ms)
    return channel, server


def _create_vault(module: object, directory: Path, label: str) -> object:
    return module.Vault.create(str(directory / f"{label}.vault"), secrets.token_bytes(24), _VAULT_PARAMS)


def make_loopback_pair(
    backend: CryptoBackend,
    transform: Callable[[np.ndarray], np.ndarray],
    endpoint_id: str,
    response_msg_type: int = MSG_TYPES["RESULT_LATENT"],
    mode: str | None = None,
    chaff_every: int = 0,
    provider_manifests: list[dict] | None = None,
    shaping_tick_ms: int = 0,
) -> tuple[SecureChannel, object]:
    if backend.kind == "zeon_crypto":
        module = backend.module
        dir_client = tempfile.TemporaryDirectory(prefix="zeon-client-vault-")
        dir_server = tempfile.TemporaryDirectory(prefix="zeon-server-vault-")
        client_vault = _create_vault(module, Path(dir_client.name), "client")
        server_vault = _create_vault(module, Path(dir_server.name), "server")
        server = FakeResponderServer(module, server_vault, client_vault.fingerprint(), transform, endpoint_id=endpoint_id, response_msg_type=response_msg_type)
        server._keepalive = [dir_client, dir_server]
        channel = ZeonCryptoChannel(module, server, client_vault, server_vault.fingerprint(), endpoint_id=endpoint_id)
        channel._keepalive = [dir_client, dir_server]
        return channel, server
    if backend.kind == "zeon_core":
        resolved_mode = mode or ("A" if response_msg_type == MSG_TYPES["TENSOR_LATENT"] else "B")
        return _zeon_core_loopback_pair(backend.module, transform, endpoint_id, response_msg_type, resolved_mode, chaff_every=chaff_every, provider_manifests=provider_manifests, shaping_tick_ms=shaping_tick_ms)
    raise ZeonError(f"loopback in-process endpoints are not available for backend {backend.kind!r}")


def make_socket_channel(
    backend: CryptoBackend,
    transport: RawTransport,
    endpoint_id: str,
    *,
    client_vault: object | None = None,
    peer_fingerprint: bytes | None = None,
    client_instance: object | None = None,
    job_context_json: bytes | None = None,
    attestation_gate: Callable[[bytes], bool] | None = None,
    chaff_every: int = 0,
    provider_manifests: list[dict] | None = None,
    mode: str | None = None,
    shaping_tick_ms: int = 0,
) -> SecureChannel:
    if backend.kind == "zeon_crypto":
        if client_vault is None or peer_fingerprint is None:
            raise ZeonError("zeon_crypto socket mode requires a client vault and the pinned peer fingerprint")
        return ZeonCryptoChannel(backend.module, transport, client_vault, peer_fingerprint, endpoint_id=endpoint_id)
    if backend.kind == "zeon_core":
        effective_job = job_context_json
        if provider_manifests is not None and effective_job is not None and len(provider_manifests) == 2:
            obj = json.loads(bytes(effective_job).decode("utf-8"))
            obj["provider_a"] = provider_manifests[0]
            obj["provider_b"] = provider_manifests[1]
            effective_job = json.dumps(obj).encode("utf-8")
        if client_instance is None or effective_job is None:
            raise ZeonError("zeon_core socket mode requires a Client instance and job context JSON")
        return ZeonCoreChannel(client_instance, effective_job, transport, endpoint_id=endpoint_id, attestation_gate=attestation_gate, chaff_every=chaff_every, provider_manifests=provider_manifests, mode=mode, shaping_tick_ms=shaping_tick_ms)
    raise ZeonError(f"unsupported crypto backend {backend.kind!r}")
