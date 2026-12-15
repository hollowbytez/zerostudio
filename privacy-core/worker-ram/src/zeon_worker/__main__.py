import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from .bootstrap import cleanup_runtime_dir, harden_process, scrub_environ
from .mode_a import DiTWorker
from .mode_b import SecretShareLinearEvaluator
from .mode_b3 import ModeB3PartyEvaluator, ZeonPPeerLink, load_block_weights_json
from .server import ZeonPWorkerConfig, ZeonPWorkerServer
from .weights import verify_weight_manifest


def _parse_ints(text: str) -> list[int]:
    cleaned = text.strip()
    if not cleaned:
        return []
    return [int(part) for part in cleaned.split(",") if part.strip() != ""]


def _scrub_and_reexec() -> None:
    before = set(os.environ.keys())
    scrub_environ()
    removed = before - set(os.environ.keys())
    if removed:
        os.environ["ZEON_ENV_SCRUBBED"] = "1"
        bootstrap = (
            "import sys, runpy; "
            f"sys.path[:0] = {list(sys.path)!r}; "
            "sys.argv = ['zeon_worker'] + sys.argv[1:]; "
            "runpy.run_module('zeon_worker', run_name='__main__')"
        )
        os.execvpe(sys.executable, [sys.executable, "-c", bootstrap, *sys.argv[1:]], dict(os.environ))


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        _scrub_and_reexec()
        scrub_environ()
    parser = argparse.ArgumentParser(description="Zeon RAM-only ZEONP loopback worker")
    parser.add_argument("--mode", choices=["A", "B", "C", "HAYSTACK", "MODE_B3"], default="A")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=17431)
    parser.add_argument("--party", type=int, choices=[0, 1], default=0)
    parser.add_argument("--weight", default="")
    parser.add_argument("--weight-dims", default="")
    parser.add_argument("--bias", default="")
    parser.add_argument("--worker-config", required=True)
    parser.add_argument("--vault-password-file", required=True)
    parser.add_argument("--vault-file", required=True)
    parser.add_argument("--vault-keyfile", default=None)
    parser.add_argument("--job-context-file", required=True)
    parser.add_argument("--weight-manifest", default=None)
    parser.add_argument("--weight-root", default=None)
    parser.add_argument("--attestation-evidence-file", default=None)
    parser.add_argument("--chaff-every", type=int, default=1)
    parser.add_argument("--shaping-tick-ms", type=int, default=0)
    parser.add_argument("--b3-weights-json", default=None, help="MODE_B3 per-block ring weight matrices as JSON")
    parser.add_argument("--tamper-output", action="store_true", help="MODE_B3 test hook: flip one output share bit")
    parser.add_argument("--tamper-mac", action="store_true", help="MODE_B3 test hook: flip one MAC share bit")
    parser.add_argument("--peer-endpoint", default=None, help="MODE_B3 party 0: peer listener HOST:PORT of party 1")
    parser.add_argument("--peer-worker-config", default=None)
    parser.add_argument("--peer-vault-file", default=None)
    parser.add_argument("--peer-vault-password-file", default=None)
    parser.add_argument("--peer-vault-keyfile", default=None)
    parser.add_argument("--peer-job-context-file", default=None)
    parser.add_argument("--no-bootstrap", action="store_true")
    args = parser.parse_args(argv)

    server_holder: list[ZeonPWorkerServer] = []

    def _exit_cleanly(_signum, _frame):
        if server_holder:
            threading.Thread(target=server_holder[0].shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _exit_cleanly)
    signal.signal(signal.SIGINT, _exit_cleanly)
    if not args.no_bootstrap:
        harden_process()

    if args.weight_manifest:
        verify_weight_manifest(args.weight_manifest, root=args.weight_root)

    import zeon_core

    worker = zeon_core.Worker(Path(args.worker_config).read_bytes())
    password = Path(args.vault_password_file).read_bytes()
    vault_bytes = Path(args.vault_file).read_bytes()
    if args.vault_keyfile:
        worker.unlock_vault_with_keyfile(password, vault_bytes, Path(args.vault_keyfile).read_bytes())
    else:
        worker.unlock_vault(password, vault_bytes)
    job_context = Path(args.job_context_file).read_bytes()

    mode_b_worker: SecretShareLinearEvaluator | None = None
    if args.mode == "B":
        if not args.weight or not args.weight_dims:
            parser.error("mode B requires --weight-dims OUTxIN and --weight CSV of int64 field weights")
        dims = args.weight_dims.lower().split("x")
        if len(dims) != 2:
            parser.error("--weight-dims must look like OUTxIN")
        out_features = int(dims[0])
        in_features = int(dims[1])
        flat_weight = _parse_ints(args.weight)
        bias_values = _parse_ints(args.bias) if args.bias else None
        mode_b_worker = SecretShareLinearEvaluator.from_flat(
            flat_weight,
            out_features,
            in_features,
            bias_values,
            party_id=args.party,
        )

    peer_worker: object | None = None
    peer_job_context = b""
    active_evaluator: object | None = mode_b_worker
    if args.mode == "MODE_B3":
        if not args.b3_weights_json:
            parser.error("mode MODE_B3 requires --b3-weights-json with per-block ring weight matrices")
        if not args.peer_worker_config or not args.peer_vault_file or not args.peer_vault_password_file or not args.peer_job_context_file:
            parser.error("mode MODE_B3 requires --peer-worker-config, --peer-vault-file, --peer-vault-password-file, and --peer-job-context-file")
        if args.party == 0 and not args.peer_endpoint:
            parser.error("mode MODE_B3 party 0 requires --peer-endpoint HOST:PORT of the party 1 peer listener")
        weights = load_block_weights_json(Path(args.b3_weights_json).read_text(encoding="utf-8"))
        evaluator_b3 = ModeB3PartyEvaluator(weights, party_id=args.party, tamper_output=bool(args.tamper_output), tamper_mac=bool(args.tamper_mac))
        peer_worker = zeon_core.Worker(Path(args.peer_worker_config).read_bytes())
        peer_password = Path(args.peer_vault_password_file).read_bytes()
        if args.peer_vault_keyfile:
            peer_worker.unlock_vault_with_keyfile(peer_password, Path(args.peer_vault_file).read_bytes(), Path(args.peer_vault_keyfile).read_bytes())
        else:
            peer_worker.unlock_vault(peer_password, Path(args.peer_vault_file).read_bytes())
        peer_job_context = Path(args.peer_job_context_file).read_bytes()
        if args.party == 0:
            peer_host, _, peer_port = str(args.peer_endpoint).rpartition(":")
            evaluator_b3.set_peer_link(ZeonPPeerLink(peer_worker, peer_job_context, peer_host or "127.0.0.1", int(peer_port)))
        active_evaluator = evaluator_b3

    evidence = Path(args.attestation_evidence_file).read_bytes() if args.attestation_evidence_file else b""
    config = ZeonPWorkerConfig(
        mode=args.mode,
        evaluator=active_evaluator,
        dit_worker=DiTWorker() if args.mode == "A" else None,
        chaff_every=int(args.chaff_every or 0),
        attestation_evidence=evidence,
        peer_worker_instance=peer_worker,
        peer_job_context_json=peer_job_context,
        shaping_tick_ms=int(args.shaping_tick_ms or 0),
    )
    launcher_runtime = os.environ.get("ZEON_RUNTIME_DIR", "")
    try:
        with ZeonPWorkerServer(
            args.host,
            args.port,
            config,
            worker_instance=worker,
            job_context_json=job_context,
        ) as server:
            server_holder.append(server)
            host, port = server.bound_address
            print(f"zeon-worker mode={args.mode} listening on {host}:{port}", flush=True)
            try:
                server.serve_forever(poll_interval=0.25)
            except KeyboardInterrupt:
                server.shutdown()
    finally:
        if launcher_runtime and not args.no_bootstrap:
            try:
                os.chdir("/")
            except OSError:
                pass
            try:
                cleanup_runtime_dir(Path(launcher_runtime))
            except (OSError, RuntimeError):
                pass
    return 0


if __name__ == "__main__":
    main()
