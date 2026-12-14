import hashlib
import ipaddress
import json
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass
from collections.abc import Callable

import numpy as np

from .mode_a import DiTWorker
from .mode_b3 import PeerListenerServer
from .mode_haystack import HaystackBatchEvaluator
from .protocol import DType
from .tensor import decode_floats, encode_floats
from .weights import verify_weight_manifest

MSG_JOB_MANIFEST = 0x10
MSG_MANIFEST_ACK = 0x11
MSG_TENSOR_CONDITION = 0x12
MSG_TENSOR_INPUT = 0x13
MSG_TENSOR_NOISE = 0x14
MSG_STEP_COMMIT = 0x20
MSG_TENSOR_LATENT = 0x21
MSG_SHARE_OFFER = 0x31
MSG_HAYSTACK_BATCH = 0x32
MSG_MODEB3_PEER_ROUND = 0x43
MSG_RESULT_LATENT = 0x50
MSG_HAYSTACK_RESULT = 0x52
MSG_KEY_RELEASE = 0x60
MSG_CHAFF = 0xFF

DTYPE_NAMES = {1: "f16", 2: "bf16", 3: "f32", 4: "i64", 5: "i32", 6: "u8"}
DTYPE_CODES = {name: code for code, name in DTYPE_NAMES.items()}


class WorkerError(RuntimeError):
    pass


def normalize_loopback_host(host: str) -> str:
    if host == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"host must be 127.0.0.1: {host!r}") from exc
    if str(address) != "127.0.0.1":
        raise ValueError(f"host must be 127.0.0.1: {host!r}")
    return "127.0.0.1"


def _bf16_to_float32(data: bytes) -> np.ndarray:
    bits = np.frombuffer(data, dtype="<u2").astype(np.uint32) << np.uint32(16)
    return bits.view(np.float32)


def _float32_to_bf16(values: np.ndarray) -> bytes:
    bits = np.ascontiguousarray(values, dtype=np.float32).view(np.uint32)
    rounded = bits + np.uint32(0x7FFF) + ((bits >> np.uint32(16)) & np.uint32(1))
    return (rounded >> np.uint32(16)).astype("<u2").tobytes()


def decode_wire_tensor(data: bytes, dtype_code: int, shape: tuple[int, ...]) -> np.ndarray:
    if dtype_code == 1:
        return np.frombuffer(data, dtype="<f2").reshape(shape).copy()
    if dtype_code == 2:
        return _bf16_to_float32(data).reshape(shape).copy()
    if dtype_code == 3:
        return np.frombuffer(data, dtype="<f4").reshape(shape).copy()
    if dtype_code == 4:
        return np.frombuffer(data, dtype="<u8").reshape(shape).copy()
    if dtype_code == 5:
        return np.frombuffer(data, dtype="<i4").reshape(shape).copy()
    if dtype_code == 6:
        return np.frombuffer(data, dtype="<u1").reshape(shape).copy()
    raise WorkerError(f"unsupported tensor dtype code {dtype_code}")


def encode_wire_tensor(tensor: np.ndarray, dtype_name: str) -> bytes:
    array = np.asarray(tensor)
    if dtype_name == "f16":
        return np.ascontiguousarray(array, dtype="<f2").tobytes()
    if dtype_name == "bf16":
        return _float32_to_bf16(array.astype(np.float32))
    if dtype_name == "f32":
        return np.ascontiguousarray(array, dtype="<f4").tobytes()
    if dtype_name == "i64":
        return np.ascontiguousarray(array, dtype="<u8").tobytes()
    if dtype_name == "i32":
        return np.ascontiguousarray(array, dtype="<i4").tobytes()
    if dtype_name == "u8":
        return np.ascontiguousarray(array, dtype="<u1").tobytes()
    raise WorkerError(f"unsupported tensor dtype {dtype_name!r}")


@dataclass
class ZeonPWorkerConfig:
    mode: str = "A"
    transform: Callable[[np.ndarray, str, int], tuple[np.ndarray, str, int]] | None = None
    evaluator: object | None = None
    provider: object | None = None
    dit_worker: DiTWorker | None = None
    chaff_every: int = 0
    attestation_evidence: bytes = b""
    job_key_sink: list | None = None
    requests_seen: int = 0
    manifest_bytes: bytes | None = None
    peer_worker_instance: object | None = None
    peer_job_context_json: bytes = b""
    shaping_tick_ms: int = 0

    def __post_init__(self) -> None:
        self.mode = (self.mode or "A").upper()
        if self.mode == "B3":
            self.mode = "MODE_B3"
        if self.mode not in ("A", "B", "C", "HAYSTACK", "MODE_B3"):
            raise WorkerError(f"unsupported worker mode {self.mode!r}")
        if self.mode in ("B", "MODE_B3") and self.evaluator is None and self.provider is None:
            raise WorkerError("mode B worker requires an int64 share evaluator or provider")
        if self.mode == "A" and self.dit_worker is None and self.transform is None and self.provider is None:
            self.dit_worker = DiTWorker()
        if self.mode == "HAYSTACK" and self.evaluator is None and self.transform is None and self.provider is None:
            self.evaluator = HaystackBatchEvaluator()

    @property
    def response_msg_type(self) -> int:
        if self.mode == "A":
            return MSG_TENSOR_LATENT
        if self.mode == "HAYSTACK":
            return MSG_HAYSTACK_RESULT
        return MSG_RESULT_LATENT


WorkerConfig = ZeonPWorkerConfig


def _parse_ztensor(module: object, blob: bytes) -> tuple[int, tuple[int, ...], int, bytes]:
    info = module.ztensor_parse(bytes(blob))
    return int(info.dtype), tuple(int(d) for d in info.shape), int(info.flags), bytes(blob[96:])


def _build_ztensor(module: object, dtype_name: str, shape: tuple[int, ...], flags: int, data: bytes) -> bytes:
    return bytes(module.ztensor_build(DTYPE_CODES[dtype_name], list(shape), bytes(data), int(flags)))


class _ConnectionState:
    def __init__(self, config: ZeonPWorkerConfig, worker_instance: object, job_context_json: bytes) -> None:
        self.config = config
        self._worker = worker_instance
        self._job_context = bytes(job_context_json)
        self._module = None
        self.session = None
        self.queue: list[bytes] = []
        self.manifest = config.manifest_bytes

    def _ensure_session(self):
        if self.session is not None:
            return self.session
        self.session = self._worker.worker_session(self._job_context)
        if self.config.provider is not None:
            setter = getattr(self.session, "set_provider", None)
            if callable(setter):
                setter(self.config.provider)
        if self.config.attestation_evidence:
            self.session.set_attestation_evidence(bytes(self.config.attestation_evidence))
        if self.config.chaff_every:
            setter = getattr(self.session, "set_chaff_every", None)
            if callable(setter):
                setter(int(self.config.chaff_every))
        if self.config.shaping_tick_ms:
            setter = getattr(self.session, "set_shaping", None)
            if callable(setter):
                setter(int(self.config.shaping_tick_ms))
        self._module = sys_zeon_core_module(self._worker)
        return self.session

    def _drain_outgoing(self) -> None:
        while True:
            frame = self.session.next_outgoing()
            if frame is None:
                return
            self.queue.append(bytes(frame))

    def _maybe_chaff(self) -> None:
        if self.config.shaping_tick_ms:
            pump = getattr(self.session, "pump_tick", None)
            if callable(pump):
                frame = pump()
                if frame:
                    self.queue.append(bytes(frame))
            return
        if not self.config.chaff_every:
            return
        take = getattr(self.session, "take_chaff", None)
        if callable(take):
            chaff = take()
            if chaff:
                self.queue.append(bytes(chaff))

    def _seal_tensor_response(self, dtype_name: str, shape: tuple[int, ...], flags: int, data: bytes) -> None:
        blob = _build_ztensor(self._module, dtype_name, tuple(shape), int(flags), data)
        self._seal_response(self.config.response_msg_type, blob)

    def _seal_response(self, msg_type: int, blob: bytes) -> None:
        if self.config.shaping_tick_ms:
            self.session.queue_shaped(msg_type, bytes(blob))
        else:
            self.queue.append(bytes(self.session.seal(msg_type, bytes(blob))))

    def _handle_tensor(self, payload: bytes) -> None:
        if self.config.mode == "MODE_B3":
            evaluator = self.config.evaluator
            if evaluator is None or not hasattr(evaluator, "run_bundle"):
                raise WorkerError("MODE_B3 worker requires a ModeB3PartyEvaluator")
            response = evaluator.run_bundle(bytes(payload))
            self._seal_response(MSG_RESULT_LATENT, bytes(response))
            return
        dtype_code, shape, flags, data = _parse_ztensor(self._module, payload)
        dtype_name = DTYPE_NAMES.get(dtype_code)
        if dtype_name is None:
            raise WorkerError(f"unsupported tensor dtype code {dtype_code}")
        if self.config.mode == "B":
            if self.config.evaluator is not None:
                out_data, out_shape = self.config.evaluator.evaluate_i64_bytes(data, shape)
                self._seal_tensor_response("i64", tuple(out_shape), flags, out_data)
                return
            raise WorkerError("mode B provider path requires evaluator-sealed shares in this worker")
        if self.config.provider is not None:
            manifest = self.manifest or b"{}"
            result = self.session.provider_dit_segment(manifest, bytes(payload), b"", 0)
            latent_blob, commit = result[0], result[1]
            self.queue.append(bytes(self.session.seal(self.config.response_msg_type, bytes(latent_blob))))
            if commit:
                self.queue.append(bytes(self.session.seal(MSG_STEP_COMMIT, bytes(commit))))
            return
        tensor = decode_wire_tensor(data, dtype_code, shape)
        if self.config.mode == "HAYSTACK" and self.config.evaluator is not None and hasattr(self.config.evaluator, "evaluate_batch"):
            out_tensor, out_dtype, out_flags = self.config.evaluator.evaluate_batch(tensor, dtype_name, flags)
            out_data = encode_wire_tensor(np.asarray(out_tensor), out_dtype)
            self._seal_tensor_response(out_dtype, tuple(np.asarray(out_tensor).shape), int(out_flags), out_data)
            return
        if self.config.transform is not None:
            out_tensor, out_dtype, out_flags = self.config.transform(tensor, dtype_name, flags)
            out_data = encode_wire_tensor(np.asarray(out_tensor), out_dtype)
            self._seal_tensor_response(out_dtype, tuple(np.asarray(out_tensor).shape), int(out_flags), out_data)
            return
        if dtype_name not in ("f16", "bf16"):
            raise WorkerError("mode A default worker requires float16 or bfloat16 tensors")
        worker_dtype = DType.FLOAT16 if dtype_name == "f16" else DType.BFLOAT16
        flat = tensor.astype(np.float32).ravel()
        from array import array as _array

        values = _array("f", (float(v) for v in flat.tolist()))
        payload_in = encode_floats(values, worker_dtype)
        out_payload = self.config.dit_worker.run(payload_in, worker_dtype, shape, 0, 1)
        out_values = decode_floats(out_payload, worker_dtype)
        out_tensor = np.array(list(out_values), dtype=np.float32).reshape(shape)
        out_data = encode_wire_tensor(out_tensor, dtype_name)
        self._seal_tensor_response(dtype_name, shape, flags, out_data)

    def _process_app_messages(self) -> None:
        while True:
            item = self.session.next_inbound()
            if item is None:
                return
            msg_type = int(item[0])
            body = bytes(item[1])
            self.config.requests_seen += 1
            if msg_type == MSG_CHAFF:
                continue
            if msg_type == MSG_JOB_MANIFEST:
                self.manifest = body
                self.config.manifest_bytes = body
                ack = json.dumps({"manifest_sha512": hashlib.sha512(body).hexdigest(), "accepted": True, "error_code": 0}).encode("utf-8")
                self.queue.append(bytes(self.session.seal(MSG_MANIFEST_ACK, ack)))
                continue
            if msg_type == MSG_KEY_RELEASE:
                if self.config.job_key_sink is not None:
                    getter = getattr(self.session, "job_key", None)
                    key = getter() if callable(getter) else None
                    self.config.job_key_sink.append(key)
                continue
            if msg_type in (MSG_TENSOR_CONDITION, MSG_TENSOR_INPUT, MSG_TENSOR_NOISE, MSG_HAYSTACK_BATCH):
                self._handle_tensor(body)
                continue
            if msg_type == MSG_SHARE_OFFER:
                continue
            raise WorkerError(f"unsupported application msg_type {msg_type}")

    def feed(self, payload: bytes) -> bytes:
        session = self._ensure_session()
        if payload:
            session.inbound(bytes(payload))
        self._drain_outgoing()
        self._process_app_messages()
        self._drain_outgoing()
        self._maybe_chaff()
        if self.queue:
            return self.queue.pop(0)
        return b""

    def close(self) -> None:
        if self.session is not None:
            close = getattr(self.session, "close", None)
            if callable(close):
                close()
            self.session = None


def sys_zeon_core_module(worker_instance: object) -> object:
    try:
        import zeon_core

        return zeon_core
    except ImportError:
        module = type(worker_instance).__module__.split(".")[0]
        import importlib

        return importlib.import_module(module)


def _read_exact(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        piece = connection.recv(count - len(chunks))
        if not piece:
            raise ConnectionError("peer closed connection")
        chunks.extend(piece)
    return bytes(chunks)


_MAX_WIRE = 2 * 1024 * 1024


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        assert isinstance(server, ZeonPWorkerServer)
        peer = self.request.getpeername()
        try:
            if str(ipaddress.ip_address(peer[0])) != "127.0.0.1":
                return
        except (IndexError, ValueError):
            return
        self.request.settimeout(120.0)
        state = _ConnectionState(server.worker_config, server.worker_instance, server.job_context_json)
        try:
            while True:
                header = _read_exact(self.request, 8)
                (size,) = struct.unpack("<Q", header)
                if size > _MAX_WIRE:
                    return
                payload = _read_exact(self.request, size) if size else b""
                response = state.feed(payload)
                self.request.sendall(struct.pack("<Q", len(response)) + response)
        except (ConnectionError, OSError, WorkerError):
            return
        except Exception:
            return
        finally:
            state.close()


class ZeonPWorkerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        config: ZeonPWorkerConfig | None = None,
        *,
        worker_instance: object = None,
        job_context_json: bytes = b"{}",
        weight_manifest: str | dict | None = None,
        weight_root: str | None = None,
    ) -> None:
        if worker_instance is None:
            raise WorkerError("ZEONP worker server requires an unlocked zeon_core Worker instance")
        if weight_manifest is not None:
            verify_weight_manifest(weight_manifest, root=weight_root)
        resolved_host = normalize_loopback_host(host)
        self.worker_config = config or ZeonPWorkerConfig()
        self.worker_instance = worker_instance
        self.job_context_json = bytes(job_context_json)
        self.peer_listener: PeerListenerServer | None = None
        self.peer_thread: threading.Thread | None = None
        self.peer_bound_address: tuple[str, int] | None = None
        super().__init__((resolved_host, port), _Handler)
        if (
            self.worker_config.mode == "MODE_B3"
            and self.worker_config.evaluator is not None
            and getattr(self.worker_config.evaluator, "party_id", None) == 1
            and self.worker_config.peer_worker_instance is not None
        ):
            self.peer_listener = PeerListenerServer(self.worker_config.evaluator, self.worker_config.peer_worker_instance, self.worker_config.peer_job_context_json)
            self.peer_thread = threading.Thread(target=self.peer_listener.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            self.peer_thread.start()
            self.peer_bound_address = self.peer_listener.bound_address

    @property
    def bound_address(self) -> tuple[str, int]:
        host, port = self.server_address[0], self.server_address[1]
        return (str(host), int(port))

    def server_close(self) -> None:
        if getattr(self, "peer_listener", None) is not None:
            listener = self.peer_listener
            self.peer_listener = None
            listener.shutdown()
            listener.server_close()
        super().server_close()

    def handle_error(self, request, client_address) -> None:
        return


LoopbackWorkerServer = ZeonPWorkerServer


def serve_loopback(
    host: str = "127.0.0.1",
    port: int = 17431,
    config: ZeonPWorkerConfig | None = None,
    *,
    worker_instance: object = None,
    job_context_json: bytes = b"{}",
) -> None:
    with ZeonPWorkerServer(host, port, config, worker_instance=worker_instance, job_context_json=job_context_json) as server:
        try:
            server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            server.shutdown()
