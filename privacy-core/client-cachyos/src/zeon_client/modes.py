from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np

from .attestation import AttestationSource, AttestationVerifier, fresh_nonce
from .backends import LocalFinisher
from .errors import ZeonError
from .memory import zeroize_buffer
from .phantom_veil import HAYSTACK_MAX_TRAJECTORIES, HAYSTACK_MIN_TRAJECTORIES, extract_real, pack_haystack
from .secret_sharing import (
    build_modeb3_bundle,
    combine_additive_field,
    combine_ring,
    field_to_float,
    float_to_field,
    float_to_ring,
    generate_alpha,
    generate_beaver_triples,
    mode_b3_triple_count,
    parse_modeb3_response,
    ring_to_float,
    split_additive_field,
    split_ring,
    verify_spdz,
)
from .transport import SecureChannel, request_tensor
from .zeonp import FLAG_CONTINUOUS, FLAG_SHARE, MSG_TYPES, t_bits_at


@dataclass(frozen=True)
class ModeAConfig:
    early_stop_index: int
    total_steps: int = 20

    def __post_init__(self) -> None:
        if self.total_steps <= 0:
            raise ValueError("total_steps must be positive")
        if not 0 <= self.early_stop_index < self.total_steps:
            raise ValueError("early_stop_index must satisfy 0 <= early_stop_index < total_steps")

    @property
    def early_stop_t_bits(self) -> str:
        return t_bits_at(self.early_stop_index, self.total_steps)


class _ManifestBoundChannel:
    def __init__(self) -> None:
        self._manifest: bytes | None = None
        self._manifest_sent_to: set[int] = set()

    def bind_job(self, manifest_bytes: bytes) -> None:
        self._manifest = bytes(manifest_bytes)
        self._manifest_sent_to = set()

    def _send_manifest(self, channel: SecureChannel) -> None:
        if self._manifest is None or id(channel) in self._manifest_sent_to:
            return
        setter = getattr(channel, "set_manifest", None)
        if callable(setter):
            setter(self._manifest)
        ack = channel.request_payload(MSG_TYPES["JOB_MANIFEST"], self._manifest, expected_type=MSG_TYPES["MANIFEST_ACK"])
        import json

        parsed = json.loads(ack.decode("utf-8"))
        if not parsed.get("accepted"):
            raise ZeonError(f"worker rejected JOB_MANIFEST: {parsed}")
        self._manifest_sent_to.add(id(channel))


class ModeAChannel(_ManifestBoundChannel):
    def __init__(self, channel: SecureChannel, config: ModeAConfig, local_finisher: LocalFinisher) -> None:
        super().__init__()
        self.channel = channel
        self.config = config
        self.local_finisher = local_finisher

    def exchange(self, conditioning: np.ndarray) -> np.ndarray:
        self._send_manifest(self.channel)
        partial = request_tensor(self.channel, conditioning, dtype="f16", msg_type=MSG_TYPES["TENSOR_CONDITION"], expected_type=MSG_TYPES["TENSOR_LATENT"]).tensor
        try:
            return self.local_finisher.finish(partial, self.config.early_stop_index)
        finally:
            zeroize_buffer(partial)


class ModeBChannel(_ManifestBoundChannel):
    def __init__(self, channel_a: SecureChannel, channel_b: SecureChannel, provider_manifests: list[dict] | None = None) -> None:
        super().__init__()
        if channel_a.endpoint_id == channel_b.endpoint_id:
            raise ZeonError("Mode B requires two genuinely independent endpoints; both sessions report the same endpoint_id")
        if provider_manifests is not None:
            from .zeonp import assert_providers_independent

            assert_providers_independent(provider_manifests)
        self.channel_a = channel_a
        self.channel_b = channel_b

    def exchange(self, conditioning: np.ndarray) -> np.ndarray:
        self._send_manifest(self.channel_a)
        self._send_manifest(self.channel_b)
        field_values = float_to_field(np.asarray(conditioning, dtype=np.float64))
        share0, share1 = split_additive_field(field_values)
        flags = FLAG_CONTINUOUS | FLAG_SHARE
        try:
            out0 = request_tensor(self.channel_a, share0, dtype="i64", msg_type=MSG_TYPES["TENSOR_CONDITION"], expected_type=MSG_TYPES["RESULT_LATENT"], flags=flags).tensor
            try:
                out1 = request_tensor(self.channel_b, share1, dtype="i64", msg_type=MSG_TYPES["TENSOR_CONDITION"], expected_type=MSG_TYPES["RESULT_LATENT"], flags=flags).tensor
            except Exception:
                zeroize_buffer(out0)
                raise
        finally:
            zeroize_buffer(share0)
            zeroize_buffer(share1)
            zeroize_buffer(field_values)
        try:
            combined = combine_additive_field(np.asarray(out0, dtype="<u8"), np.asarray(out1, dtype="<u8"))
        finally:
            zeroize_buffer(out0)
            zeroize_buffer(out1)
        try:
            return field_to_float(combined)
        finally:
            zeroize_buffer(combined)


class ModeCChannel(_ManifestBoundChannel):
    def __init__(
        self,
        channel_factory: Callable[[], SecureChannel],
        attestation_source: AttestationSource,
        verifier: AttestationVerifier,
        nonce_factory=fresh_nonce,
    ) -> None:
        super().__init__()
        self.channel_factory = channel_factory
        self.attestation_source = attestation_source
        self.verifier = verifier
        self.nonce_factory = nonce_factory
        self._channel: SecureChannel | None = None

    def establish(self) -> SecureChannel:
        if self._channel is not None:
            return self._channel
        nonce = self.nonce_factory(32)
        quote = self.attestation_source.fetch(nonce)
        self.verifier.verify_or_abort(quote, nonce)
        self._channel = self.channel_factory()
        return self._channel

    def exchange(self, conditioning: np.ndarray) -> np.ndarray:
        channel = self.establish()
        self._send_manifest(channel)
        return request_tensor(channel, conditioning, dtype="f16", msg_type=MSG_TYPES["TENSOR_CONDITION"], expected_type=MSG_TYPES["RESULT_LATENT"]).tensor

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
            self._channel = None


class HaystackChannel(_ManifestBoundChannel):
    def __init__(self, channel: SecureChannel, decoys: int = 16, module: object | None = None, latent_shape: tuple[int, ...] | None = None) -> None:
        super().__init__()
        if not HAYSTACK_MIN_TRAJECTORIES <= int(decoys) <= HAYSTACK_MAX_TRAJECTORIES:
            raise ZeonError(f"HAYSTACK_INVALID: trajectory count must be in {HAYSTACK_MIN_TRAJECTORIES}..{HAYSTACK_MAX_TRAJECTORIES}")
        self.channel = channel
        self.decoys = int(decoys)
        self.module = module
        self.latent_shape = tuple(latent_shape) if latent_shape is not None else None

    def exchange(self, conditioning: np.ndarray) -> np.ndarray:
        self._send_manifest(self.channel)
        packed = pack_haystack(np.asarray(conditioning, dtype="<f2"), n_trajectories=self.decoys, module=self.module)
        try:
            result = request_tensor(self.channel, packed.batch, dtype="f16", msg_type=MSG_TYPES["HAYSTACK_BATCH"], expected_type=MSG_TYPES["HAYSTACK_RESULT"]).tensor
        finally:
            zeroize_buffer(packed.batch)
        try:
            real = extract_real(result, packed.real_slot)
        finally:
            wipe = getattr(packed.real_slot, "wipe", None)
            if callable(wipe):
                wipe()
        if self.latent_shape is not None and tuple(real.shape) != self.latent_shape and real.size == int(np.prod(self.latent_shape)):
            real = real.reshape(self.latent_shape)
            return real
        return real


class ModeB3Channel(_ManifestBoundChannel):
    def __init__(self, channel_a: SecureChannel, channel_b: SecureChannel, provider_manifests: list[dict] | None = None, blocks: int = 2, d_ff: int | None = None, module: object | None = None, latent_shape: tuple[int, ...] | None = None) -> None:
        super().__init__()
        if channel_a.endpoint_id == channel_b.endpoint_id:
            raise ZeonError("Mode B3 requires two genuinely independent endpoints; both sessions report the same endpoint_id")
        if provider_manifests is not None:
            from .zeonp import assert_providers_independent

            assert_providers_independent(provider_manifests)
        if int(blocks) < 1:
            raise ZeonError("MODEB3_INVALID: blocks must be positive")
        self.channel_a = channel_a
        self.channel_b = channel_b
        self.provider_manifests = provider_manifests
        self.blocks = int(blocks)
        self.d_ff = int(d_ff) if d_ff is not None else None
        self.module = module
        self.latent_shape = tuple(latent_shape) if latent_shape is not None else None

    def exchange(self, conditioning: np.ndarray) -> np.ndarray:
        array = np.asarray(conditioning)
        if array.ndim != 2:
            raise ZeonError("MODEB3_INVALID: Mode B3 conditioning must be rank-2 [batch, d_model]")
        batch, d_model = int(array.shape[0]), int(array.shape[1])
        d_ff = self.d_ff if self.d_ff is not None else 2 * d_model
        self._send_manifest(self.channel_a)
        self._send_manifest(self.channel_b)
        alpha, alpha_handle = generate_alpha(self.module)
        try:
            ring = float_to_ring(array.astype(np.float64))
            try:
                x0, x1 = split_ring(ring)
                gamma_values = np.mod(ring.astype(object) * int(alpha), 1 << 64).astype("<u8")
                try:
                    g0_arr, g1_arr = split_ring(gamma_values)
                finally:
                    zeroize_buffer(gamma_values)
            finally:
                zeroize_buffer(ring)
            alpha0 = secrets.randbits(64)
            alpha1 = (int(alpha) - alpha0) % (1 << 64)
            count = mode_b3_triple_count(batch, d_model, d_ff, self.blocks)
            triples0, triples1 = generate_beaver_triples(count, alpha)
            bundle0 = build_modeb3_bundle((batch, d_model), x0, g0_arr, alpha0, triples0, self.blocks, d_ff)
            bundle1 = build_modeb3_bundle((batch, d_model), x1, g1_arr, alpha1, triples1, self.blocks, d_ff)
            try:
                sender_b = getattr(self.channel_b, "send_payload", None)
                sender_a = getattr(self.channel_a, "send_payload", None)
                if not callable(sender_b) or not callable(sender_a):
                    raise ZeonError("MODEB3_INVALID: Mode B3 requires real socket channels with fire-and-forget send")
                sender_b(MSG_TYPES["TENSOR_CONDITION"], bundle1)
                sender_a(MSG_TYPES["TENSOR_CONDITION"], bundle0)
            finally:
                zeroize_buffer(bytearray(bundle0))
                zeroize_buffer(bytearray(bundle1))
            response0 = self.channel_a.recv_payload(expected_type=MSG_TYPES["RESULT_LATENT"])
            z0, mac0, _header0 = parse_modeb3_response(response0)
            response1 = self.channel_b.recv_payload(expected_type=MSG_TYPES["RESULT_LATENT"])
            z1, mac1, _header1 = parse_modeb3_response(response1)
            try:
                if not verify_spdz(alpha, alpha_handle, self.module, z0, z1, mac0, mac1):
                    error = ZeonError("SPDZ_MAC_FAIL: Mode B3 output MAC verification failed; aborting before local decoding")
                    error.code = 0x101E
                    raise error
                combined = combine_ring(z0, z1)
            finally:
                zeroize_buffer(z0)
                zeroize_buffer(z1)
                zeroize_buffer(mac0)
                zeroize_buffer(mac1)
            try:
                decoded = ring_to_float(combined)
            finally:
                zeroize_buffer(combined)
            zeroize_buffer(x0)
            zeroize_buffer(x1)
            zeroize_buffer(g0_arr)
            zeroize_buffer(g1_arr)
            if self.latent_shape is not None and tuple(decoded.shape) != self.latent_shape and decoded.size == int(np.prod(self.latent_shape)):
                decoded = decoded.reshape(self.latent_shape)
            return decoded
        finally:
            wipe = getattr(alpha_handle, "wipe", None)
            if callable(wipe):
                wipe()


def route_channel(mode: str, **channels: object):
    normalized = mode.strip().lower()
    if normalized == "a":
        return channels["mode_a"]
    if normalized == "b":
        return channels["mode_b"]
    if normalized == "c":
        return channels["mode_c"]
    if normalized == "haystack":
        return channels["haystack"]
    if normalized in ("mode_b3", "b3"):
        return channels["mode_b3"]
    raise ZeonError(f"unknown mode {mode!r}; expected 'a', 'b', 'c', 'haystack', or 'mode_b3'")
