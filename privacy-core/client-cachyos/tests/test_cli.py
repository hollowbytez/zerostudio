import hashlib
import json
import sys

from PIL import Image

from zeon_client.cli import main

MEASUREMENT = hashlib.sha256(b"cpu-measurement").hexdigest()
GPU_MEASUREMENT = hashlib.sha256(b"gpu-measurement").hexdigest()


def _base_run(tmp_path, mode):
    return [
        "run",
        "--mode",
        mode,
        "--backend",
        "stub",
        "--allow-stub-backend",
        "--loopback",
        "--prompt",
        "a red cat",
        "--unsafe-argv-prompt",
        "--output",
        str(tmp_path / "out.png"),
        "--fixed-tokens",
        "16",
        "--embedding-dim",
        "8",
        "--latent-channels",
        "4",
        "--latent-height",
        "4",
        "--latent-width",
        "4",
    ]


def test_cli_mode_a_loopback_stub(tmp_path, capsys):
    output = tmp_path / "out.png"
    code = main(_base_run(tmp_path, "a"))
    assert code == 0
    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert report["mode"] == "a" and report["fixed_tokens"] == 16
    with Image.open(output) as image:
        assert image.mode == "RGBA"


def test_cli_mode_b_loopback_stub(tmp_path):
    assert main(_base_run(tmp_path, "b")) == 0
    assert (tmp_path / "out.png").is_file()


def test_cli_mode_c_stub_attestation(tmp_path):
    argv = _base_run(tmp_path, "c") + [
        "--allow-stub-attestation",
        "--expected-measurement",
        MEASUREMENT,
        "--expected-gpu-measurement",
        GPU_MEASUREMENT,
        "--min-security-version",
        "1",
    ]
    assert main(argv) == 0
    assert (tmp_path / "out.png").is_file()


def test_cli_mode_c_without_stub_attestation_fails_closed(tmp_path, capsys):
    argv = _base_run(tmp_path, "c") + [
        "--expected-measurement",
        MEASUREMENT,
        "--expected-gpu-measurement",
        GPU_MEASUREMENT,
    ]
    assert main(argv) != 0
    assert not (tmp_path / "out.png").exists()


def test_cli_stub_backend_requires_explicit_acknowledgement(tmp_path):
    argv = _base_run(tmp_path, "a")
    argv.remove("--allow-stub-backend")
    assert main(argv) != 0
    assert not (tmp_path / "out.png").exists()


def test_cli_prompt_from_file_and_stdin(tmp_path, monkeypatch):
    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text("a blue door\n", encoding="utf-8")
    argv = _base_run(tmp_path, "a")
    argv[argv.index("--prompt") + 1] = ""
    argv[argv.index("--prompt")] = "--prompt-file"
    argv[argv.index("--prompt-file") + 1] = str(prompt_file)
    assert main(argv) == 0

    argv2 = _base_run(tmp_path, "a")
    argv2[argv2.index("--prompt") + 1] = ""
    argv2.remove("--prompt")
    argv2.remove("")
    monkeypatch.setattr(sys, "stdin", _Stdin("from stdin prompt\n"))
    assert main(argv2) == 0


class _Stdin:
    def __init__(self, text):
        self._text = text

    def read(self):
        return self._text


def test_cli_check_reports_pq_and_crypto(tmp_path, capsys):
    argv = ["check", "--text-model", str(tmp_path / "m.gguf"), "--vae-model", str(tmp_path / "v.safetensors")]
    assert main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["crypto_ok"] is True
    assert report["crypto_kind"] in ("zeon_crypto", "zeon_core")
    assert report["ssh_pq_kex"] == "mlkem768x25519-sha256"
    assert report["fixed_token_count"] == 512
    assert "0-bit cryptographic privacy" in report["privacy_labels"]["A"]


def test_cli_tunnel_ssh_dry_run(tmp_path, capsys):
    known = tmp_path / "known_hosts"
    known.write_text("host ssh-ed25519 AAAA\n", encoding="utf-8")
    argv = ["tunnel", "ssh", "--dry-run", "--host", "gpu.internal", "--known-hosts", str(known), "--local-port", "17860", "--remote-port", "7860"]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out.strip())
    joined = " ".join(payload["argv"])
    assert "mlkem768x25519-sha256" in joined
    assert "127.0.0.1:17860:127.0.0.1:7860" in joined
    assert "StrictHostKeyChecking=yes" in joined


def test_cli_tunnel_wireguard_dry_run(tmp_path, capsys):
    secret = tmp_path / "client.rosenpass-secret"
    public = tmp_path / "server.rosenpass-public"
    secret.mkdir(mode=0o700)
    public.mkdir(mode=0o700)
    argv = ["tunnel", "wireguard", "--dry-run", "--secret-dir", str(secret), "--peer-public-dir", str(public), "--endpoint-host", "127.0.0.1"]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out.strip())
    assert payload["argv"][:2] == ["rp", "exchange"]


def test_cli_missing_crypto_fails(tmp_path, monkeypatch):
    from zeon_client.errors import CryptoCoreUnavailable

    def unavailable(*args, **kwargs):
        raise CryptoCoreUnavailable("crypto-core PyO3 module not found")

    monkeypatch.setattr("zeon_client.cli.load_crypto_backend", unavailable)
    argv = _base_run(tmp_path, "a")
    assert main(argv) != 0
    assert not (tmp_path / "out.png").exists()


def test_cli_prompt_argv_rejected_without_unsafe_flag(tmp_path):
    argv = _base_run(tmp_path, "a")
    argv.remove("--unsafe-argv-prompt")
    assert main(argv) != 0
    assert not (tmp_path / "out.png").exists()
