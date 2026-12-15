# Zeon RAM-Only Worker (`worker-ram/`)

Zero-footprint remote GPU worker. It binds **strictly** to `127.0.0.1`
(`localhost` is resolved to `127.0.0.1`; every other host is refused),
relocates all
runtime state into `/dev/shm` (tmpfs), and never writes prompts, latents, or
images to persistent storage.

The network path is ZEONP (`contracts/interface.md`) over loopback TCP:
every connection completes the Triple-Hybrid PQ handshake (cookie
challenge, X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE, dual
ML-DSA-87 + SLH-DSA-SHAKE-256s authentication) and Dual-AEAD bucket-padded
framing before any tensor is accepted. The legacy `ZWN1` codec in
`protocol.py` remains only as a local frame-format utility and is not
accepted on any socket. Worker startup scrubs the process environment to
an allowlist and re-execs when secrets were present, so
`/proc/<pid>/environ` never carries parent API keys. Model-weight files
named in `--weight-manifest` are SHA-256-verified before serving.

## Modes

| Mode | Worker | Behaviour |
|------|--------|-----------|
| A | `DiTWorker` (`mode_a.py`) | Executes a Flow-Matching DiT step range `[t_start, t_end]` (integers, `0..1000`) in RAM/VRAM. A production DiT block is injected as `step_fn` (pure Python/`array('f')`) or `torch_step_fn` (run under `torch.inference_mode()`). The default step is a deterministic reference velocity for smoke tests, not a trained model. |
| B | `SecretShareLinearEvaluator` (`mode_b.py`) | 2PC additive-secret-sharing linear layer. Each party evaluates `y_share = W · x_share` (+ bias for party 0) on its own share only. There is deliberately no reconstruction/combine entry point; shares are never summed inside the worker. |
| C | `AttestationResponder` (`mode_c.py`) | Handshake responder for NVIDIA H100/H200 Confidential Computing inside Intel TDX or AMD SEV-SNP guests. Detects TEE/class/state from CPU flags, `/dev/tdx_guest`, `/dev/sev-guest`, and `nvidia-smi conf-compute -q`. Returns quote material collected via the kernel TSM configfs interface, operator-provisioned report files (`ZEON_TDX_QUOTE_PATH`, `ZEON_SEV_SNP_REPORT_PATH`, `ZEON_NVIDIA_REPORT_PATH`), or an injected `QuoteSource`. **It never fabricates a quote**: with no hardware evidence the bundle has `attested=false` and empty quotes. The bundle binds the response to the challenge with `SHA-256(context ‖ nonce)`; that digest is a binding aid, not a signature: verification stays with NRAS / Intel Trust Authority / verifier of the underlying quotes. |

## Legacy local codec (`protocol.py`, not a network protocol)

Fixed 50-byte little-endian header + contiguous raw payload. This codec is
retained for local unit tests and tensor helpers only; the ZEONP server
rejects it on the wire.

```
offset  field
0       magic            b"ZWN1"
4       version          u8 = 1
5       mode             u8: 1=A, 2=B, 3=C
6       dtype            u8: 0=NONE (mode C), 1=float16, 2=bfloat16
7       reserved         u8 = 0
8       ndim             u16 (1..4)
10      shape[4]         u32 x4 (entries past ndim must be 0)
26      payload_len      u32
30      t_start          u32
34      t_end            u32
38      job_id           u64
46      payload_crc32    u32
```

Validation is strict and happens before payload allocation wherever the
header alone suffices: unknown mode/dtype, rank/dimension bounds, trailing
nonzero shape entries, element-count and payload caps (64 MiB tensor
payload, 1 MiB attestation payload), shape/payload-length agreement
(`elements × 2` bytes), timestep rules per mode, exact frame length, and
CRC32. Payloads beginning with serialized-object encodings (pickle protocol
bytes `\x80\x02`–`\x80\x05`, or ZIP `PK\x03\x04` as produced by checkpoint
containers) are rejected even with a valid CRC. There is no `pickle`,
`torch.load`, `eval`, or arbitrary deserialization anywhere in socket
handling: only `struct` header parsing and raw `float16`/`bfloat16`
buffers (`tensor.py`). Mode C payloads are opaque challenge/report bytes
bounded to 1 MiB, with the responder enforcing a 16–64 byte nonce.

## Zero-footprint execution (`bootstrap.py`)

`harden_process()` refuses to start unless the runtime root is a tmpfs
mount (checked against `/proc/self/mounts`), then:

- creates `/dev/shm/zeon-worker-<pid>/` (mode `0700`) with cache/tmp/home
  subdirectories, `chdir`s into it, and registers cleanup that wipes and
  unlinks runtime files at exit;
- sets `PYTHONDONTWRITEBYTECODE=1`, `PYTHONPYCACHEPREFIX` under the runtime
  dir, `HISTFILE=/dev/null`, `PYTHONHISTFILE=/dev/null`,
  `PYTHONINSPECT=0`, `PYTHONNOUSERSITE=1`;
- redirects `HOME`, `XDG_*`, `TMPDIR/TEMP/TMP`, `CUDA_CACHE_PATH`,
  `TORCH_HOME`, `HF_HOME`, `MPLCONFIGDIR` into the RAM runtime dir;
- sets `RLIMIT_CORE = 0` via `resource.setrlimit`.

The library server itself does not call `harden_process()`; the CLI entry
point (`python -m zeon_worker`) and `deploy/launch-worker-shm.sh` do.

## Scrubbing (`scrubbing.py`)

After every step and every job: tensor buffers are overwritten in place
(`tensor.zero_()` / `ctypes.memset` on host `bytearray`/`array` buffers),
then `torch.cuda.synchronize()`, then `torch.cuda.empty_cache()`, then
`gc.collect()`. Request payload buffers are wiped by the server after
dispatch, response payloads after send. Honest limit: `zero_()` +
synchronize + `empty_cache()` is the strongest portable software scrub;
pages the caching allocator has already returned to the driver before
scrubbing are not retroactively zeroed, so scrub immediately and never
share the allocator with untrusted code.

## Run

```bash
# ZEONP worker (operator-provisioned identity/vault/job files required):
python3 -m zeon_worker --mode A --host 127.0.0.1 --port 17431 \
  --worker-config ~/.config/zeon/worker-config.json \
  --vault-file ~/.config/zeon/worker.vault \
  --vault-password-file ~/.config/zeon/worker-password.bin \
  --job-context-file ~/.config/zeon/job.json \
  --weight-manifest ~/.config/zeon/weights.json --weight-root ~/.config/zeon

# Mode B party 0, 1x2 int64 field weight, bias [5]:
python3 -m zeon_worker --mode B --party 0 --weight-dims 1x2 \
  --weight 1,2 --bias 5 --host 127.0.0.1 --port 17431 \
  --worker-config ~/.config/zeon/worker-config.json \
  --vault-file ~/.config/zeon/worker.vault \
  --vault-password-file ~/.config/zeon/worker-password.bin \
  --job-context-file ~/.config/zeon/job.json
```
