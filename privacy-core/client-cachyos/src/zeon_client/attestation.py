from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import time
from dataclasses import dataclass, field
from typing import Protocol
from collections.abc import Callable

from .errors import AttestationError

ALLOWED_CPU_TEES = frozenset({"tdx", "sev-snp"})


@dataclass
class QuoteBundle:
    gpu_quote: bytes
    cpu_tee: str
    cpu_quote: bytes
    measurement_hex: str
    gpu_measurement_hex: str
    nonce_hex: str
    issued_at_unix: float
    security_version: int
    debug: bool
    signature: bytes
    signer_key_id: str = ""

    def payload_bytes(self) -> bytes:
        fields = [
            self.gpu_quote,
            self.cpu_tee.encode("utf-8"),
            self.cpu_quote,
            self.measurement_hex.lower().encode("utf-8"),
            self.gpu_measurement_hex.lower().encode("utf-8"),
            self.nonce_hex.lower().encode("utf-8"),
            str(int(self.issued_at_unix)).encode("utf-8"),
            str(int(self.security_version)).encode("utf-8"),
            b"debug" if self.debug else b"release",
        ]
        return b"|".join(fields)

    def to_json_bytes(self) -> bytes:
        return json.dumps(
            {
                "gpu_quote": base64.b64encode(self.gpu_quote).decode("ascii"),
                "cpu_tee": self.cpu_tee,
                "cpu_quote": base64.b64encode(self.cpu_quote).decode("ascii"),
                "measurement_hex": self.measurement_hex,
                "gpu_measurement_hex": self.gpu_measurement_hex,
                "nonce_hex": self.nonce_hex,
                "issued_at_unix": self.issued_at_unix,
                "security_version": self.security_version,
                "debug": self.debug,
                "signature": base64.b64encode(self.signature).decode("ascii"),
                "signer_key_id": self.signer_key_id,
            }
        ).encode("utf-8")

    @classmethod
    def from_json_bytes(cls, data: bytes) -> QuoteBundle:
        obj = json.loads(data.decode("utf-8"))
        return cls(
            gpu_quote=base64.b64decode(obj["gpu_quote"]),
            cpu_tee=str(obj["cpu_tee"]),
            cpu_quote=base64.b64decode(obj["cpu_quote"]),
            measurement_hex=str(obj["measurement_hex"]),
            gpu_measurement_hex=str(obj["gpu_measurement_hex"]),
            nonce_hex=str(obj["nonce_hex"]),
            issued_at_unix=float(obj["issued_at_unix"]),
            security_version=int(obj["security_version"]),
            debug=bool(obj["debug"]),
            signature=base64.b64decode(obj["signature"]),
            signer_key_id=str(obj.get("signer_key_id", "")),
        )


SignatureVerifier = Callable[[bytes, bytes, str], bool]


class HmacSignatureVerifier:
    def __init__(self, key: bytes) -> None:
        self._key = bytes(key)

    def __call__(self, payload: bytes, signature: bytes, key_id: str) -> bool:
        expected = hmac.new(self._key, payload, hashlib.sha256).digest()
        return hmac.compare_digest(expected, bytes(signature))

    def sign(self, payload: bytes) -> bytes:
        return hmac.new(self._key, payload, hashlib.sha256).digest()


@dataclass(frozen=True)
class AttestationPolicy:
    expected_measurement_hex: str
    expected_gpu_measurement_hex: str
    min_security_version: int = 1
    max_age_seconds: float = 300.0
    allowed_cpu_tees: frozenset[str] = field(default=ALLOWED_CPU_TEES)


class AttestationVerifier:
    def __init__(self, policy: AttestationPolicy, signature_verifier: SignatureVerifier | None = None, clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self.signature_verifier = signature_verifier
        self.clock = clock

    def verify(self, quote: QuoteBundle, expected_nonce: bytes) -> None:
        if not quote.gpu_quote or not quote.cpu_quote:
            raise AttestationError("missing-quote", "both NVIDIA GPU TEE and CPU TEE quotes are required")
        if quote.cpu_tee not in self.policy.allowed_cpu_tees:
            raise AttestationError("unsupported-cpu-tee", f"expected one of {sorted(self.policy.allowed_cpu_tees)}, got {quote.cpu_tee!r}")
        if quote.debug:
            raise AttestationError("debug-quote", "debug-mode TEE quote refused")
        if not hmac.compare_digest(quote.measurement_hex.lower(), self.policy.expected_measurement_hex.lower()):
            raise AttestationError("measurement-mismatch", "CPU TEE measurement does not match the pinned measurement")
        if not hmac.compare_digest(quote.gpu_measurement_hex.lower(), self.policy.expected_gpu_measurement_hex.lower()):
            raise AttestationError("gpu-measurement-mismatch", "NVIDIA GPU TEE measurement does not match the pinned measurement")
        if quote.security_version < self.policy.min_security_version:
            raise AttestationError("security-version-too-low", f"{quote.security_version} < {self.policy.min_security_version}")
        if not hmac.compare_digest(quote.nonce_hex.lower(), expected_nonce.hex().lower()):
            raise AttestationError("nonce-mismatch", "quote is not bound to this session nonce")
        age = self.clock() - float(quote.issued_at_unix)
        if age < -30.0 or age > self.policy.max_age_seconds:
            raise AttestationError("stale-quote", f"quote age {age:.1f}s outside allowed window")
        if self.signature_verifier is None:
            raise AttestationError("no-signature-verifier", "no vendor-root signature verifier configured; refusing to release key material")
        if not self.signature_verifier(quote.payload_bytes(), quote.signature, quote.signer_key_id):
            raise AttestationError("bad-signature", "quote signature verification failed")

    def verify_or_abort(self, quote: QuoteBundle, expected_nonce: bytes) -> None:
        self.verify(quote, expected_nonce)


class AttestationSource(Protocol):
    def fetch(self, nonce: bytes) -> QuoteBundle: ...


class SocketAttestationSource:
    def __init__(self, host: str, port: int, timeout: float = 30.0) -> None:
        from .transport import require_loopback

        self.host = require_loopback(host)
        self.port = port
        self.timeout = timeout

    def fetch(self, nonce: bytes) -> QuoteBundle:
        request = json.dumps({"nonce_hex": nonce.hex()}).encode("utf-8") + b"\n"
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.sendall(request)
            chunks = bytearray()
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                chunks.extend(piece)
        return QuoteBundle.from_json_bytes(bytes(chunks))


class StubAttestationSource:
    def __init__(self, signer: HmacSignatureVerifier, measurement_hex: str, gpu_measurement_hex: str, security_version: int = 1, cpu_tee: str = "tdx") -> None:
        self.signer = signer
        self.measurement_hex = measurement_hex
        self.gpu_measurement_hex = gpu_measurement_hex
        self.security_version = security_version
        self.cpu_tee = cpu_tee

    def fetch(self, nonce: bytes) -> QuoteBundle:
        quote = QuoteBundle(
            gpu_quote=b"stub-nvidia-gpu-tee-cc-quote",
            cpu_tee=self.cpu_tee,
            cpu_quote=b"stub-cpu-tee-quote",
            measurement_hex=self.measurement_hex,
            gpu_measurement_hex=self.gpu_measurement_hex,
            nonce_hex=nonce.hex(),
            issued_at_unix=time.time(),
            security_version=self.security_version,
            debug=False,
            signature=b"",
            signer_key_id="stub-hmac",
        )
        quote.signature = self.signer.sign(quote.payload_bytes())
        return quote


def fresh_nonce(size: int = 32) -> bytes:
    return secrets.token_bytes(size)


def contract_attest_nonce(h_final: bytes, job_id: bytes) -> bytes:
    from .zeonp import derive_attest_nonce

    return derive_attest_nonce(h_final, job_id)
