import hashlib
import os
import re
import struct
import subprocess
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any, Protocol
from collections.abc import Callable

from .protocol import DType, Frame, FrameHeader, Mode
from .scrubbing import wipe_buffer

_BUNDLE_MAGIC = b"ZQA1"
_BUNDLE_HEADER = struct.Struct("<4sBBBBIIIII")
_DIGEST_SIZE = 32
_MIN_CHALLENGE = 16
_MAX_CHALLENGE = 64
_MAX_QUOTE_BYTES = 256 * 1024
_MAX_NAME_BYTES = 128
_MAX_DETAIL_BYTES = 512
_CHALLENGE_CONTEXT = b"zeon-worker-attestation-v1\x00"


class TeeKind(IntEnum):
    NONE = 0
    TDX = 1
    SEV_SNP = 2
    UNKNOWN = 3


class GpuCcStatus(IntEnum):
    UNKNOWN = 0
    ON = 1
    OFF = 2
    UNAVAILABLE = 3


@dataclass(frozen=True)
class QuoteMaterial:
    tee_kind: TeeKind = TeeKind.NONE
    gpu_cc_status: GpuCcStatus = GpuCcStatus.UNKNOWN
    gpu_name: str = ""
    tdx_quote: bytes = b""
    sev_snp_report: bytes = b""
    nvidia_report: bytes = b""
    details: tuple[str, ...] = ()


@dataclass(frozen=True)
class AttestationBundle:
    tee_kind: TeeKind
    gpu_cc_status: GpuCcStatus
    gpu_name: str
    tdx_quote: bytes
    sev_snp_report: bytes
    nvidia_report: bytes
    challenge_digest: bytes
    attested: bool
    detail: str = ""


class QuoteSource(Protocol):
    def collect(self, challenge: bytes) -> QuoteMaterial:
        ...


def detect_tee(
    cpuinfo_text: str,
    *,
    exists: Callable[[str], bool] = os.path.exists,
) -> TeeKind:
    flags = cpuinfo_text.lower()
    if "tdx_guest" in flags or exists("/dev/tdx_guest"):
        return TeeKind.TDX
    if "sev_snp" in flags or exists("/dev/sev-guest"):
        return TeeKind.SEV_SNP
    return TeeKind.NONE


def parse_nvidia_cc_status(text: str) -> GpuCcStatus:
    match = re.search(r"CC State\s*:\s*(ON|OFF)\b", text, re.IGNORECASE)
    if match is None:
        return GpuCcStatus.UNKNOWN
    return GpuCcStatus.ON if match.group(1).upper() == "ON" else GpuCcStatus.OFF


def parse_gpu_name(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:_MAX_NAME_BYTES]
    return ""


def _read_bounded(path: str | Path, limit: int = _MAX_QUOTE_BYTES) -> bytes:
    candidate = Path(path)
    try:
        data = candidate.read_bytes()
    except OSError:
        return b""
    return data[:limit]


def _run_text(argv: list[str], runner: Callable[..., Any] | None) -> str:
    run = runner or subprocess.run
    try:
        result = run(
            argv,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if getattr(result, "returncode", 1) != 0:
        return ""
    return str(getattr(result, "stdout", "") or "")


class EnvironmentQuoteSource:
    def __init__(
        self,
        cpuinfo_path: str = "/proc/cpuinfo",
        *,
        exists: Callable[[str], bool] = os.path.exists,
        runner: Callable[..., Any] | None = None,
        tdx_configfs_root: str = "/sys/kernel/config/tsm/report",
    ) -> None:
        self._cpuinfo_path = cpuinfo_path
        self._exists = exists
        self._runner = runner
        self._tdx_configfs_root = tdx_configfs_root

    def _collect_tdx_configfs(self, report_data: bytes) -> bytes:
        base = Path(self._tdx_configfs_root)
        if not base.exists():
            return b""
        entry = base / "zeon-worker"
        try:
            entry.mkdir()
            try:
                (entry / "report_data").write_bytes(report_data)
                return (entry / "report_bin").read_bytes()[:_MAX_QUOTE_BYTES]
            finally:
                try:
                    entry.rmdir()
                except OSError:
                    pass
        except OSError:
            return b""

    def collect(self, challenge: bytes) -> QuoteMaterial:
        details: list[str] = []
        try:
            cpuinfo = Path(self._cpuinfo_path).read_text(
                errors="ignore"
            )
        except OSError:
            cpuinfo = ""
        tee_kind = detect_tee(cpuinfo, exists=self._exists)

        cc_text = _run_text(["nvidia-smi", "conf-compute", "-q"], self._runner)
        if cc_text:
            gpu_status = parse_nvidia_cc_status(cc_text)
            name_text = _run_text(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                self._runner,
            )
            gpu_name = parse_gpu_name(name_text)
        else:
            gpu_status = GpuCcStatus.UNAVAILABLE
            gpu_name = ""
            details.append("nvidia-smi unavailable")

        tdx_quote = b""
        sev_snp_report = b""
        nvidia_report = b""
        if tee_kind is TeeKind.TDX:
            env_path = os.environ.get("ZEON_TDX_QUOTE_PATH", "")
            if env_path:
                tdx_quote = _read_bounded(env_path)
            if not tdx_quote:
                tdx_quote = self._collect_tdx_configfs(
                    hashlib.sha512(challenge).digest()
                )
            if not tdx_quote:
                details.append("tdx quote unavailable from kernel interface")
        elif tee_kind is TeeKind.SEV_SNP:
            env_path = os.environ.get("ZEON_SEV_SNP_REPORT_PATH", "")
            if env_path:
                sev_snp_report = _read_bounded(env_path)
            if not sev_snp_report:
                details.append(
                    "sev-snp report requires an injected guest reporting source"
                )

        nvidia_path = os.environ.get("ZEON_NVIDIA_REPORT_PATH", "")
        if nvidia_path:
            nvidia_report = _read_bounded(nvidia_path)

        return QuoteMaterial(
            tee_kind=tee_kind,
            gpu_cc_status=gpu_status,
            gpu_name=gpu_name,
            tdx_quote=tdx_quote,
            sev_snp_report=sev_snp_report,
            nvidia_report=nvidia_report,
            details=tuple(details),
        )


def encode_bundle(bundle: AttestationBundle) -> bytearray:
    if len(bundle.challenge_digest) != _DIGEST_SIZE:
        raise ValueError("challenge digest must be 32 bytes")
    for quote in (bundle.tdx_quote, bundle.sev_snp_report, bundle.nvidia_report):
        if len(quote) > _MAX_QUOTE_BYTES:
            raise ValueError("quote exceeds size limit")
    name = bundle.gpu_name.encode("ascii", errors="ignore")[:_MAX_NAME_BYTES]
    detail = bundle.detail.encode("ascii", errors="ignore")[:_MAX_DETAIL_BYTES]
    header = _BUNDLE_HEADER.pack(
        _BUNDLE_MAGIC,
        int(bundle.tee_kind),
        int(bundle.gpu_cc_status),
        1 if bundle.attested else 0,
        0,
        len(bundle.tdx_quote),
        len(bundle.sev_snp_report),
        len(bundle.nvidia_report),
        len(name),
        len(detail),
    )
    return bytearray(header + bundle.challenge_digest + name + detail + bundle.tdx_quote + bundle.sev_snp_report + bundle.nvidia_report)


def decode_bundle(data: bytes | bytearray) -> AttestationBundle:
    prefix_len = _BUNDLE_HEADER.size + _DIGEST_SIZE
    if len(data) < prefix_len:
        raise ValueError("attestation bundle shorter than header")
    fields = _BUNDLE_HEADER.unpack(bytes(data[: _BUNDLE_HEADER.size]))
    magic, tee_int, gpu_int, attested_int, reserved, tdx_len, snp_len, nv_len, name_len, detail_len = fields
    if magic != _BUNDLE_MAGIC:
        raise ValueError("invalid attestation bundle magic")
    if reserved != 0:
        raise ValueError("reserved bundle byte must be zero")
    if max(tdx_len, snp_len, nv_len) > _MAX_QUOTE_BYTES:
        raise ValueError("quote exceeds size limit")
    if name_len > _MAX_NAME_BYTES or detail_len > _MAX_DETAIL_BYTES:
        raise ValueError("bundle metadata exceeds size limit")
    expected = prefix_len + name_len + detail_len + tdx_len + snp_len + nv_len
    if len(data) != expected:
        raise ValueError("attestation bundle length mismatch")
    offset = _BUNDLE_HEADER.size
    digest = bytes(data[offset : offset + _DIGEST_SIZE])
    offset += _DIGEST_SIZE
    name = bytes(data[offset : offset + name_len]).decode("ascii", errors="ignore")
    offset += name_len
    detail = bytes(data[offset : offset + detail_len]).decode(
        "ascii", errors="ignore"
    )
    offset += detail_len
    tdx_quote = bytes(data[offset : offset + tdx_len])
    offset += tdx_len
    sev_snp_report = bytes(data[offset : offset + snp_len])
    offset += snp_len
    nvidia_report = bytes(data[offset : offset + nv_len])
    return AttestationBundle(
        tee_kind=TeeKind(tee_int),
        gpu_cc_status=GpuCcStatus(gpu_int),
        gpu_name=name,
        tdx_quote=tdx_quote,
        sev_snp_report=sev_snp_report,
        nvidia_report=nvidia_report,
        challenge_digest=digest,
        attested=bool(attested_int),
        detail=detail,
    )


class AttestationResponder:
    def __init__(self, source: QuoteSource | None = None) -> None:
        self._source = source or EnvironmentQuoteSource()

    def respond(self, payload: bytearray) -> bytearray:
        if len(payload) < _MIN_CHALLENGE or len(payload) > _MAX_CHALLENGE:
            raise ValueError("attestation challenge must be 16..64 bytes")
        challenge = bytearray(payload)
        try:
            material = self._source.collect(bytes(challenge))
            digest = hashlib.sha256(_CHALLENGE_CONTEXT + bytes(challenge)).digest()
            attested = bool(
                material.tdx_quote or material.sev_snp_report or material.nvidia_report
            )
            detail = "; ".join(material.details)[:_MAX_DETAIL_BYTES]
            bundle = AttestationBundle(
                tee_kind=material.tee_kind,
                gpu_cc_status=material.gpu_cc_status,
                gpu_name=material.gpu_name,
                tdx_quote=material.tdx_quote,
                sev_snp_report=material.sev_snp_report,
                nvidia_report=material.nvidia_report,
                challenge_digest=digest,
                attested=attested,
                detail=detail,
            )
            return encode_bundle(bundle)
        finally:
            wipe_buffer(challenge)

    def respond_frame(self, frame: Frame) -> Frame:
        payload = self.respond(frame.payload)
        header = FrameHeader(
            mode=Mode.C,
            dtype=DType.NONE,
            shape=(len(payload),),
            t_start=0,
            t_end=0,
            job_id=frame.header.job_id,
        )
        return Frame(header=header, payload=payload)
