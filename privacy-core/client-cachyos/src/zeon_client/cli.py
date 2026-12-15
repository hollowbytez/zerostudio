from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

import numpy as np

from .attestation import AttestationPolicy, AttestationVerifier, HmacSignatureVerifier, SocketAttestationSource, StubAttestationSource
from .backends import DeterministicTextEncoder, DeterministicVaeDecoder, StubLocalFinisher, SubprocessLocalFinisher, SubprocessTextEncoder, SubprocessVaeDecoder
from .crypto_iface import CryptoBackend, load_crypto_backend
from .embeddings import FIXED_TOKEN_COUNT, TEXT_ENCODER_MODEL, VAE_MODEL
from .errors import ZeonError
from .memory import zeroize_buffer
from .modalities import ModalityCodec, normalize_modality
from .modes import HaystackChannel, ModeAChannel, ModeAConfig, ModeB3Channel, ModeBChannel, ModeCChannel
from .pipeline import PipelineConfig, SequentialPipeline
from .transport import SocketTransport, make_loopback_pair, make_socket_channel
from .tunnel import PQ_KEX, WireGuardRosenpassTunnel, build_rosenpass_argv, build_ssh_argv, ssh_supports_pq
from .zeonp import FIELD_P, MSG_TYPES, PRIVACY_LABELS


def _load_backend(args: argparse.Namespace) -> CryptoBackend:
    return load_crypto_backend(explicit=getattr(args, "crypto_core", None))


def _stub_latent_transform(latent_shape: tuple[int, int, int]):
    def transform(conditioning: np.ndarray) -> np.ndarray:
        seed = int.from_bytes(hashlib.sha256(np.ascontiguousarray(conditioning, dtype="<f2").tobytes()[:65536]).digest()[:8], "little")
        rng = np.random.default_rng(seed)
        return rng.standard_normal(latent_shape, dtype=np.float32).astype("<f2") * np.float32(0.5)

    return transform


def _stub_share_transform(latent_shape: tuple[int, int, int]):
    def transform(shares: np.ndarray) -> np.ndarray:
        flat = (np.asarray(shares, dtype=object).ravel() * 3) % FIELD_P
        wanted = int(np.prod(latent_shape))
        if flat.size < wanted:
            flat = np.resize(flat, wanted)
        elif flat.size > wanted:
            flat = flat[:wanted]
        return np.array(flat.tolist(), dtype=object).astype("<u8").reshape(latent_shape)

    return transform


def _stub_batch_transform():
    def transform(tensor: np.ndarray) -> np.ndarray:
        return (np.asarray(tensor, dtype=np.float32) * np.float32(2.0)).astype("<f2")

    return transform


def _build_backends(args: argparse.Namespace, embedding_dim: int):
    if args.backend == "stub":
        if not args.allow_stub_backend:
            raise ZeonError("--backend stub requires --allow-stub-backend (stub backends do not run real model weights)")
        return DeterministicTextEncoder(embedding_dim=embedding_dim), DeterministicVaeDecoder(), StubLocalFinisher()
    if not args.text_helper or not args.vae_helper:
        raise ZeonError("--backend subprocess requires --text-helper and --vae-helper argv commands")
    finisher = StubLocalFinisher() if args.allow_stub_backend else SubprocessLocalFinisher(args.local_finisher_helper) if args.local_finisher_helper else None
    if finisher is None:
        raise ZeonError("Mode A subprocess backend requires --local-finisher-helper (or --allow-stub-backend for the stub finisher)")
    return SubprocessTextEncoder(args.text_helper, embedding_dim=embedding_dim), SubprocessVaeDecoder(args.vae_helper), finisher


def _socket_channel(args: argparse.Namespace, backend: CryptoBackend, endpoint: str, endpoint_id: str, provider_manifests: list[dict] | None = None):
    host, _, port = endpoint.rpartition(":")
    raw = SocketTransport(host, int(port), endpoint_id=endpoint_id)
    client_vault = None
    peer_fingerprint = None
    client_instance = None
    job_context = None
    if backend.kind == "zeon_crypto":
        if not args.client_vault or not args.vault_password_file or not args.peer_fingerprint_hex:
            raise ZeonError("zeon_crypto socket mode requires --client-vault, --vault-password-file, and --peer-fingerprint-hex")
        password = bytearray(Path(args.vault_password_file).read_bytes())
        try:
            client_vault = backend.module.Vault.load(str(args.client_vault), bytes(password))
        finally:
            zeroize_buffer(password)
        peer_fingerprint = bytes.fromhex(args.peer_fingerprint_hex)
    elif backend.kind == "zeon_core":
        if not args.peer_config or not args.job_context_file or not args.client_vault or not args.vault_password_file:
            raise ZeonError("zeon_core socket mode requires --peer-config, --job-context-file, --client-vault, and --vault-password-file")
        client_instance = backend.module.Client(Path(args.peer_config).read_bytes())
        password = bytearray(Path(args.vault_password_file).read_bytes())
        try:
            keyfile_bytes = Path(args.vault_keyfile).read_bytes() if getattr(args, "vault_keyfile", None) else None
            if keyfile_bytes is not None:
                client_instance.unlock_vault_with_keyfile(bytes(password), Path(args.client_vault).read_bytes(), bytes(keyfile_bytes))
            else:
                client_instance.unlock_vault(bytes(password), Path(args.client_vault).read_bytes())
        finally:
            zeroize_buffer(password)
        job_context = Path(args.job_context_file).read_bytes()
    return make_socket_channel(
        backend,
        raw,
        endpoint_id,
        client_vault=client_vault,
        peer_fingerprint=peer_fingerprint,
        client_instance=client_instance,
        job_context_json=job_context,
        chaff_every=int(getattr(args, "chaff_every", 0) or 0),
        provider_manifests=provider_manifests,
        mode=(getattr(args, "mode", None) or "A").upper(),
        shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0),
    )


def _check_provider_manifests(manifests: list[dict], module: object) -> None:
    check = getattr(module, "check_provider_independence", None)
    if callable(check):
        try:
            check(json.dumps(manifests[0]).encode("utf-8"), json.dumps(manifests[1]).encode("utf-8"))
        except Exception as exc:
            code = getattr(exc, "code", None)
            if code == 0x3002:
                raise ZeonError("PROVIDER_NOT_INDEPENDENT: Mode B providers are not independent") from exc
            raise ZeonError(f"PROVIDER_NOT_INDEPENDENT: {exc}") from exc
    from .zeonp import assert_providers_independent

    assert_providers_independent(manifests)


def _build_channel(args: argparse.Namespace, backend: CryptoBackend, finisher, latent_shape: tuple[int, int, int], sessions: list, servers: list):
    if args.mode == "a":
        config = ModeAConfig(early_stop_index=args.early_stop_t, total_steps=args.total_steps)
        if args.loopback:
            channel, server = make_loopback_pair(backend, _stub_latent_transform(latent_shape), "loopback-mode-a", response_msg_type=MSG_TYPES["TENSOR_LATENT"], mode="A", chaff_every=int(getattr(args, "chaff_every", 0) or 0), shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0))
            sessions.append(channel)
            servers.append(server)
        else:
            if not args.endpoint:
                raise ZeonError("Mode A requires --endpoint HOST:PORT over a loopback tunnel forward, or --loopback with --allow-stub-backend")
            channel = _socket_channel(args, backend, args.endpoint, "mode-a-endpoint")
            sessions.append(channel)
        return ModeAChannel(channel, config, finisher)
    if args.mode == "b":
        if args.loopback:
            manifests = [
                {"provider_id": "loopback-a", "operator_id": "operator-a", "parent_id": "parent-a", "jurisdiction": "DE", "hypervisor_operator": "hv-a"},
                {"provider_id": "loopback-b", "operator_id": "operator-b", "parent_id": "parent-b", "jurisdiction": "FR", "hypervisor_operator": "hv-b"},
            ]
            _check_provider_manifests(manifests, backend.module)
            channel_a, server_a = make_loopback_pair(backend, _stub_share_transform(latent_shape), "party-1", response_msg_type=MSG_TYPES["RESULT_LATENT"], mode="B", chaff_every=int(getattr(args, "chaff_every", 0) or 0), provider_manifests=manifests, shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0))
            channel_b, server_b = make_loopback_pair(backend, _stub_share_transform(latent_shape), "party-2", response_msg_type=MSG_TYPES["RESULT_LATENT"], mode="B", chaff_every=int(getattr(args, "chaff_every", 0) or 0), provider_manifests=manifests, shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0))
            sessions.extend([channel_a, channel_b])
            servers.extend([server_a, server_b])
            return ModeBChannel(channel_a, channel_b, provider_manifests=manifests)
        if not args.endpoint_a or not args.endpoint_b:
            raise ZeonError("Mode B requires --endpoint-a and --endpoint-b on independent loopback forwards, or --loopback with --allow-stub-backend")
        manifest_a_file = getattr(args, "provider_manifest_a", None)
        manifest_b_file = getattr(args, "provider_manifest_b", None)
        if not manifest_a_file or not manifest_b_file:
            raise ZeonError("Mode B requires --provider-manifest-a and --provider-manifest-b signed provider manifest files")
        manifests = [json.loads(Path(manifest_a_file).read_text(encoding="utf-8")), json.loads(Path(manifest_b_file).read_text(encoding="utf-8"))]
        _check_provider_manifests(manifests, backend.module)
        channel_a = _socket_channel(args, backend, args.endpoint_a, "party-1", provider_manifests=manifests)
        channel_b = _socket_channel(args, backend, args.endpoint_b, "party-2", provider_manifests=manifests)
        sessions.extend([channel_a, channel_b])
        return ModeBChannel(channel_a, channel_b, provider_manifests=manifests)
    if args.mode == "haystack":
        decoys = int(getattr(args, "decoys", 16))
        if not 8 <= decoys <= 32:
            raise ZeonError("HAYSTACK_INVALID: --decoys trajectory count must be in 8..32")
        latent_shape = (args.latent_channels, args.latent_height, args.latent_width)
        if args.loopback:
            channel, server = make_loopback_pair(backend, _stub_batch_transform(), "haystack-endpoint", response_msg_type=MSG_TYPES["HAYSTACK_RESULT"], mode="HAYSTACK", chaff_every=int(getattr(args, "chaff_every", 0) or 0), shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0))
            sessions.append(channel)
            servers.append(server)
        else:
            if not args.endpoint:
                raise ZeonError("Haystack mode requires --endpoint HOST:PORT over a loopback tunnel forward, or --loopback with --allow-stub-backend")
            channel = _socket_channel(args, backend, args.endpoint, "haystack-endpoint")
            sessions.append(channel)
        return HaystackChannel(channel, decoys=decoys, module=backend.module, latent_shape=latent_shape)
    if args.mode == "mode_b3":
        if args.loopback:
            raise ZeonError("Mode B3 loopback is not supported: run two real ZEONP TCP workers with a server-server peer channel (worker --mode MODE_B3)")
        if not args.endpoint_a or not args.endpoint_b:
            raise ZeonError("Mode B3 requires --endpoint-a and --endpoint-b on independent loopback forwards")
        manifest_a_file = getattr(args, "provider_manifest_a", None)
        manifest_b_file = getattr(args, "provider_manifest_b", None)
        if not manifest_a_file or not manifest_b_file:
            raise ZeonError("Mode B3 requires --provider-manifest-a and --provider-manifest-b signed provider manifest files")
        manifests = [json.loads(Path(manifest_a_file).read_text(encoding="utf-8")), json.loads(Path(manifest_b_file).read_text(encoding="utf-8"))]
        _check_provider_manifests(manifests, backend.module)
        channel_a = _socket_channel(args, backend, args.endpoint_a, "party-1", provider_manifests=manifests)
        channel_b = _socket_channel(args, backend, args.endpoint_b, "party-2", provider_manifests=manifests)
        sessions.extend([channel_a, channel_b])
        latent_shape = (args.latent_channels, args.latent_height, args.latent_width)
        return ModeB3Channel(channel_a, channel_b, provider_manifests=manifests, blocks=int(getattr(args, "b3_blocks", 2)), module=backend.module, latent_shape=latent_shape)
    if args.mode == "c":
        if not args.expected_measurement or not args.expected_gpu_measurement:
            raise ZeonError("Mode C requires --expected-measurement and --expected-gpu-measurement")
        policy = AttestationPolicy(expected_measurement_hex=args.expected_measurement, expected_gpu_measurement_hex=args.expected_gpu_measurement, min_security_version=args.min_security_version)
        if args.loopback:
            if not args.allow_stub_attestation:
                raise ZeonError("Mode C --loopback requires --allow-stub-attestation; production Mode C uses SocketAttestationSource with a vendor signature verifier")
            stub_key = hashlib.sha256(b"zeon-stub-attestation-key").digest()
            signer = HmacSignatureVerifier(stub_key)
            source = StubAttestationSource(signer, args.expected_measurement, args.expected_gpu_measurement, security_version=args.min_security_version)
            verifier = AttestationVerifier(policy, signature_verifier=signer)

            def factory():
                channel, server = make_loopback_pair(backend, _stub_latent_transform(latent_shape), "loopback-mode-c", response_msg_type=MSG_TYPES["RESULT_LATENT"], mode="C", chaff_every=int(getattr(args, "chaff_every", 0) or 0), shaping_tick_ms=int(getattr(args, "shaping_tick_ms", 0) or 0))
                sessions.append(channel)
                servers.append(server)
                return channel

            return ModeCChannel(factory, source, verifier)
        if not args.attestation_endpoint:
            raise ZeonError("Mode C requires --attestation-endpoint HOST:PORT (loopback)")
        host, _, port = args.attestation_endpoint.rpartition(":")
        source = SocketAttestationSource(host, int(port))
        verifier = AttestationVerifier(policy, signature_verifier=None)
        if not args.endpoint:
            raise ZeonError("Mode C requires --endpoint HOST:PORT over a loopback tunnel forward")
        channel_holder: list = []

        def socket_factory():
            channel = _socket_channel(args, backend, args.endpoint, "mode-c-endpoint")
            channel_holder.append(channel)
            sessions.append(channel)
            return channel

        mode_c = ModeCChannel(socket_factory, source, verifier)
        channel_holder.append(mode_c)
        return mode_c
    raise ZeonError(f"unknown mode {args.mode!r}")


def _read_prompt(args: argparse.Namespace) -> str:
    if args.prompt_file:
        return Path(args.prompt_file).read_text(encoding="utf-8").strip()
    if args.prompt:
        if not getattr(args, "unsafe_argv_prompt", False):
            raise ZeonError("--prompt is rejected: prompt would appear in /proc/<pid>/cmdline and Python heap; use --prompt-file or stdin, or pass --unsafe-argv-prompt")
        return args.prompt
    return sys.stdin.read().strip()


def _read_prompt_handle(args: argparse.Namespace, module: object):
    if args.prompt and not getattr(args, "unsafe_argv_prompt", False):
        raise ZeonError("--prompt is rejected: prompt would appear in /proc/<pid>/cmdline and Python heap; use --prompt-file or stdin, or pass --unsafe-argv-prompt")
    if args.prompt_file:
        return module.SecretHandle.from_file(str(args.prompt_file))
    if args.prompt:
        return module.SecretHandle(args.prompt.encode("utf-8"))
    stdin = sys.stdin
    fd = None
    buffer = getattr(stdin, "buffer", None)
    try:
        fd = buffer.fileno() if buffer is not None else stdin.fileno()
    except Exception:
        fd = None
    if fd is not None:
        return module.SecretHandle.from_fd(int(fd), 4 * 1024 * 1024)
    data = stdin.read()
    if isinstance(data, str):
        data = data.encode("utf-8")
    return module.SecretHandle(bytes(data).strip())


def _cmd_run(args: argparse.Namespace) -> int:
    backend = _load_backend(args)
    if int(getattr(args, "shaping_tick_ms", 0) or 0) < 0:
        raise ZeonError("--shaping-tick-ms must be non-negative")
    modality = normalize_modality(getattr(args, "modality", "text") or "text")
    modality_handle = None
    if modality != "text":
        if not getattr(args, "input_file", None):
            raise ZeonError("--modality image/audio/video requires --input-file")
        handle_factory = getattr(backend.module, "SecretHandle", None) if backend.module is not None else None
        if callable(handle_factory) and hasattr(handle_factory, "from_file"):
            modality_handle = handle_factory.from_file(str(args.input_file))
        else:
            modality_handle = Path(args.input_file).read_bytes()
    prompt_handle = None
    prompt = None
    if modality == "text" and backend.module is not None and hasattr(backend.module, "SecretHandle"):
        prompt_handle = _read_prompt_handle(args, backend.module)
        if len(prompt_handle) == 0:
            prompt_handle.wipe()
            raise ZeonError("prompt is empty (pass --prompt-file or stdin, or --unsafe-argv-prompt with --prompt)")
    elif modality == "text":
        prompt = _read_prompt(args)
        if not prompt:
            raise ZeonError("prompt is empty (pass --prompt-file or stdin)")
    latent_shape = (args.latent_channels, args.latent_height, args.latent_width)
    text_encoder, vae_decoder, finisher = _build_backends(args, args.embedding_dim)
    sessions: list = []
    servers: list = []
    channel = _build_channel(args, backend, finisher, latent_shape, sessions, servers)
    tunnel = None
    try:
        if args.tunnel == "ssh":
            if args.loopback:
                raise ZeonError("--tunnel ssh cannot be combined with --loopback")
            if not args.tunnel_host or not args.known_hosts:
                raise ZeonError("--tunnel ssh requires --tunnel-host and --known-hosts")
            argv = build_ssh_argv(host=args.tunnel_host, known_hosts=Path(args.known_hosts), identity_file=Path(args.identity_file) if args.identity_file else None, user=args.ssh_user, local_port=args.local_port, remote_port=args.remote_port, ssh_port=args.ssh_port)
            from .tunnel import SshTunnel

            tunnel = SshTunnel(argv, local_port=args.local_port)
            tunnel.start()
        if args.tunnel == "wireguard":
            raise ZeonError("WireGuard+Rosenpass tunnel is launched via the `tunnel wireguard` subcommand/library; use SSH tunnel or an already-established rosenpass0 interface for `run`")
        tee_policy = args.tee_policy_sha512
        if args.mode == "c" and tee_policy is None and args.allow_stub_attestation:
            tee_policy = hashlib.sha512(b"zeon-stub-tee-policy").hexdigest()
        pipeline = SequentialPipeline(
            text_encoder,
            vae_decoder,
            channel,
            config=PipelineConfig(
                fixed_tokens=args.fixed_tokens,
                text_model=Path(args.text_model),
                vae_model=Path(args.vae_model),
                text_model_sha256=getattr(args, "text_model_sha256", None),
                vae_model_sha256=getattr(args, "vae_model_sha256", None),
                mode=args.mode.upper(),
                image_width=args.image_width,
                image_height=args.image_height,
                steps=args.total_steps,
                client_id=args.client_id,
                worker_id=args.worker_id,
                worker2_id=args.worker2_id if args.mode in ("b", "mode_b3") else None,
                tee_policy_sha512=tee_policy,
                modality=modality,
            ),
            codec=ModalityCodec(latent_shape=latent_shape, module=backend.module),
        )
        if modality != "text":
            try:
                result = pipeline.run_modality(modality, modality_handle, Path(args.output), latent_shape=latent_shape)
            finally:
                wipe = getattr(modality_handle, "wipe", None)
                if callable(wipe):
                    wipe()
        elif prompt_handle is not None:
            try:
                result = pipeline.run_handle(prompt_handle, Path(args.output))
            finally:
                prompt_handle.wipe()
        else:
            result = pipeline.run(prompt, Path(args.output))
        print(json.dumps({"output": str(result.output_png), "fixed_tokens": result.fixed_tokens, "embedding_dim": result.embedding_dim, "latent_shape": list(result.latent_shape), "manifest_sha512": result.manifest_sha512, "mode": args.mode, "privacy": PRIVACY_LABELS[args.mode.upper()], "crypto_kind": backend.kind, "crypto_source": backend.kind, "crypto_module": backend.module_name}))
        return 0
    finally:
        if tunnel is not None:
            tunnel.close()
        for session in sessions:
            session.close()
        for server in servers:
            server.close()
        close = getattr(channel, "close", None)
        if callable(close):
            close()


def _cmd_check(args: argparse.Namespace) -> int:
    report: dict[str, object] = {}
    report["python"] = sys.version.split()[0]
    try:
        import PIL
        import numpy

        report["numpy"] = numpy.__version__
        report["pillow"] = PIL.__version__
        report["core_deps_ok"] = True
    except ImportError as exc:
        report["core_deps_ok"] = False
        report["core_deps_error"] = str(exc)
    try:
        backend = _load_backend(args)
        report["crypto_kind"] = backend.kind
        report["crypto_source"] = backend.kind
        report["crypto_module"] = backend.module_name
        report["crypto_ok"] = True
    except Exception as exc:
        report["crypto_ok"] = False
        report["crypto_error"] = str(exc)
    report["ssh_binary"] = shutil.which("ssh")
    report["ssh_pq_kex"] = PQ_KEX
    report["ssh_supports_pq"] = ssh_supports_pq() if report["ssh_binary"] else False
    report["sd_cli"] = shutil.which("sd-cli")
    report["llama_cli"] = shutil.which("llama-cli")
    report["rp"] = shutil.which("rp")
    report["wg"] = shutil.which("wg")
    report["text_model_expected"] = TEXT_ENCODER_MODEL
    report["vae_model_expected"] = VAE_MODEL
    report["fixed_token_count"] = FIXED_TOKEN_COUNT
    report["privacy_labels"] = PRIVACY_LABELS
    for label, value in (("text_model", args.text_model), ("vae_model", args.vae_model)):
        report[f"{label}_present"] = Path(value).is_file() if value else False
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("core_deps_ok") and report.get("crypto_ok") else 1


def _cmd_tunnel(args: argparse.Namespace) -> int:
    if args.tunnel_kind == "ssh":
        argv = build_ssh_argv(host=args.host, known_hosts=Path(args.known_hosts), identity_file=Path(args.identity_file) if args.identity_file else None, user=args.user, local_port=args.local_port, remote_port=args.remote_port, ssh_port=args.port)
        if args.dry_run:
            print(json.dumps({"argv": argv}))
            return 0
        from .tunnel import SshTunnel

        with SshTunnel(argv, local_port=args.local_port):
            print(json.dumps({"tunnel": f"127.0.0.1:{args.local_port}", "kex": PQ_KEX}))
            try:
                import select

                select.select([sys.stdin], [], [])
            except KeyboardInterrupt:
                return 0
        return 0
    argv = build_rosenpass_argv(secret_dir=Path(args.secret_dir), peer_public_dir=Path(args.peer_public_dir), interface=args.interface, listen_port=args.listen_port, endpoint_host=args.endpoint_host, endpoint_port=args.endpoint_port)
    if args.dry_run:
        print(json.dumps({"argv": argv, "note": "rp brings up the WireGuard interface; session traffic must use 127.0.0.1 forwards over the tunnel"}))
        return 0
    with WireGuardRosenpassTunnel(argv, interface=args.interface):
        print(json.dumps({"tunnel_interface": args.interface}))
        try:
            import select

            select.select([sys.stdin], [], [])
        except KeyboardInterrupt:
            return 0
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zeon-client", description="CachyOS low-RAM sequential client for Qwen3-VL-8B text encoding and local VAE decode")
    parser.add_argument("--crypto-core", default=None, help="path to crypto-core PyO3 module (.so) or directory")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the sequential pipeline in Mode A, B, C, Haystack, or Mode B3")
    run.add_argument("--mode", choices=["a", "b", "c", "haystack", "mode_b3"], required=True)
    run.add_argument("--modality", choices=["text", "audio", "image", "video"], default="text", help="input modality routed through the universal ModalityCodec")
    run.add_argument("--input-file", default=None, help="raw input file for non-text modalities")
    run.add_argument("--decoys", type=int, default=16, help="Haystack total trajectory count in 8..32 (real trajectory plus decoys)")
    run.add_argument("--b3-blocks", type=int, default=2, help="Mode B3 polynomial block count (must match both workers)")
    run.add_argument("--shaping-tick-ms", type=int, default=0, help="constant-rate 64KB shaping tick in ms (0 disables; e.g. 50)")
    run.add_argument("--prompt", default=None)
    run.add_argument("--unsafe-argv-prompt", action="store_true", help="allow --prompt argv input (exposes prompt in /proc/<pid>/cmdline)")
    run.add_argument("--prompt-file", default=None)
    run.add_argument("--output", required=True)
    run.add_argument("--backend", choices=["stub", "subprocess"], default="subprocess")
    run.add_argument("--allow-stub-backend", action="store_true")
    run.add_argument("--text-model", default=TEXT_ENCODER_MODEL)
    run.add_argument("--vae-model", default=VAE_MODEL)
    run.add_argument("--text-helper", nargs="+", default=None, help="helper argv; {model} is substituted, prompt is sent on stdin")
    run.add_argument("--vae-helper", nargs="+", default=None, help="helper argv; {model} is substituted, ZTENSOR1 latent is sent on stdin")
    run.add_argument("--local-finisher-helper", nargs="+", default=None, help="helper argv; {stop_t} is substituted, ZTENSOR1 goes on stdin, ZTENSOR1 comes back on stdout")
    run.add_argument("--fixed-tokens", type=int, default=FIXED_TOKEN_COUNT)
    run.add_argument("--embedding-dim", type=int, default=4096)
    run.add_argument("--early-stop-t", type=int, default=5, help="Mode A early-stop step index in [0, total_steps)")
    run.add_argument("--total-steps", type=int, default=20)
    run.add_argument("--loopback", action="store_true", help="in-process fake diffusion endpoint (requires --allow-stub-backend)")
    run.add_argument("--endpoint", default=None, help="Mode A/C endpoint HOST:PORT on 127.0.0.1")
    run.add_argument("--endpoint-a", default=None)
    run.add_argument("--endpoint-b", default=None)
    run.add_argument("--attestation-endpoint", default=None)
    run.add_argument("--expected-measurement", default=None)
    run.add_argument("--expected-gpu-measurement", default=None)
    run.add_argument("--min-security-version", type=int, default=1)
    run.add_argument("--allow-stub-attestation", action="store_true")
    run.add_argument("--tee-policy-sha512", default=None)
    run.add_argument("--client-id", default="client")
    run.add_argument("--worker-id", default="worker")
    run.add_argument("--worker2-id", default="worker2")
    run.add_argument("--image-width", type=int, default=1024)
    run.add_argument("--image-height", type=int, default=1024)
    run.add_argument("--client-vault", default=None, help="zeon_crypto socket mode: client vault file")
    run.add_argument("--vault-password-file", default=None)
    run.add_argument("--peer-fingerprint-hex", default=None)
    run.add_argument("--peer-config", default=None, help="zeon_core socket mode: PeerConfig JSON file")
    run.add_argument("--job-context-file", default=None, help="zeon_core socket mode: job context JSON file")
    run.add_argument("--vault-keyfile", default=None, help="zeon_core socket mode: optional 32-byte offline vault keyfile")
    run.add_argument("--provider-manifest-a", default=None, help="Mode B socket mode: signed provider manifest JSON for server A")
    run.add_argument("--provider-manifest-b", default=None, help="Mode B socket mode: signed provider manifest JSON for server B")
    run.add_argument("--text-model-sha256", default=None, help="expected SHA-256 hex pin for the text encoder weight file")
    run.add_argument("--vae-model-sha256", default=None, help="expected SHA-256 hex pin for the VAE weight file")
    run.add_argument("--chaff-every", type=int, default=1, help="emit one chaff frame after every N data frames (0 disables)")
    run.add_argument("--tunnel", choices=["none", "ssh", "wireguard"], default="none")
    run.add_argument("--tunnel-host", default=None)
    run.add_argument("--known-hosts", default=None)
    run.add_argument("--identity-file", default=None)
    run.add_argument("--ssh-user", default="zeon")
    run.add_argument("--ssh-port", type=int, default=22)
    run.add_argument("--local-port", type=int, default=17860)
    run.add_argument("--remote-port", type=int, default=7860)
    run.add_argument("--latent-channels", type=int, default=64)
    run.add_argument("--latent-height", type=int, default=16)
    run.add_argument("--latent-width", type=int, default=16)
    run.set_defaults(func=_cmd_run)

    check = sub.add_parser("check", help="report crypto, tunnel, and model prerequisites")
    check.add_argument("--text-model", default=TEXT_ENCODER_MODEL)
    check.add_argument("--vae-model", default=VAE_MODEL)
    check.set_defaults(func=_cmd_check)

    tunnel = sub.add_parser("tunnel", help="launch a hardened PQ tunnel")
    tunnel.add_argument("tunnel_kind", choices=["ssh", "wireguard"])
    tunnel.add_argument("--dry-run", action="store_true")
    tunnel.add_argument("--host", default=None)
    tunnel.add_argument("--known-hosts", default=None)
    tunnel.add_argument("--identity-file", default=None)
    tunnel.add_argument("--user", default="zeon")
    tunnel.add_argument("--port", type=int, default=22)
    tunnel.add_argument("--local-port", type=int, default=17860)
    tunnel.add_argument("--remote-port", type=int, default=7860)
    tunnel.add_argument("--secret-dir", default=None)
    tunnel.add_argument("--peer-public-dir", default=None)
    tunnel.add_argument("--interface", default="rosenpass0")
    tunnel.add_argument("--listen-port", type=int, default=9999)
    tunnel.add_argument("--endpoint-host", default=None)
    tunnel.add_argument("--endpoint-port", type=int, default=None)
    tunnel.set_defaults(func=_cmd_tunnel)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ZeonError as exc:
        print(f"zeon-client: error: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
