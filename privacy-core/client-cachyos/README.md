# Zeon trusted local client: CachyOS (Section 2)

A trusted Python client for a CachyOS Arch Linux laptop (KDE Plasma, CPU-only,
4-8 GB RAM), built against the frozen `contracts/interface.md` (ZEONP v1).
It runs the text encoder and the VAE decoder **sequentially, never
simultaneously**, sends only padded conditioning tensors (or field shares of
them) over a post-quantum tunnel inside a ZEONP session to untrusted GPU
node(s), and decodes the returned latent to a local PNG in RAM.

## Layout

```text
src/zeon_client/
  zeonp.py           ZEONP v1 constants, ZTENSOR1, CRC-32C, JOB_MANIFEST, t bits
  pipeline.py        sequential stage orchestration (text -> transmit -> VAE)
  embeddings.py      fixed-token padding (512 tokens), model file constants
  backends.py        Qwen3-VL-8B text encoder + VAE decoder + local finisher
  tensor_framing.py  ZTENSOR1 encode/decode (float16/bfloat16/float32/I64...)
  crypto_iface.py    strict loader for the crypto-core PyO3 module (see below)
  transport.py       loopback socket transport, ZEONP session channels, fakes
  tunnel.py          OpenSSH and WireGuard+Rosenpass hardened launchers
  attestation.py     NVIDIA GPU TEE + Intel TDX / AMD SEV-SNP quote verification
  secret_sharing.py  Mode B additive shares over Z_p, p = 2^64 - 59
  modes.py           Mode A / B / C channels
  memory.py          ctypes.memset zeroization, SecureBuffer, stage ledger
  cli.py             zeon-client CLI (run / check / tunnel)
docs/crypto-contract.md   dual-surface FFI contract the loader enforces
tests/                    pytest suite (see "Tests" below)
```

## Sequential low-RAM pipeline

`SequentialPipeline.run()` is a three-stage state machine guarded by a
`StageLedger` that refuses to admit two heavy stages at once:

1. **Stage 1: text encoding.** The `Qwen3-VL-8B` (`Q4_K_M` GGUF) text encoder
   backend encodes the prompt to `[tokens, 4096]` float16 rows. The result is
   zero-padded (or, if it exceeds the budget, rejected) to a fixed token count
   (default 512) so wire length reveals nothing about prompt length. The raw
   embedding buffer is zeroized with `ctypes.memset`, the backend is closed,
   and only then does the stage ledger release the text-encoder slot.
2. **Stage 2: transmit.** A ZEONP `JOB_MANIFEST` (contract §8.2: protocol,
   job id, mode, suite, image size, Euler `t` bit schedule descending
   1.0 -> 0.0, tensor roles with SHA-256, seed commitment, byte caps) is bound
   and sent for acknowledgement, then the padded tensor travels as a
   `ZTENSOR1` payload in a `TENSOR_CONDITION` frame inside the crypto-core
   ZEONP session. Mode-specific handling (early stop / secret shares /
   attestation) lives in `modes.py`. The conditioning buffer is zeroized after
   the exchange.
3. **Stage 3: VAE decode.** Only now is the 64-channel RGBA VAE decoder
   (~350 MB working set) loaded: the text encoder is already freed. The clean
   latent is decoded strictly in local RAM, written to the output PNG with
   `0600` permissions, and every tensor/image buffer (latent, PNG bytes,
   backend internals) is zeroized via `ctypes.memset`, including on failure
   paths (`try/finally` in every stage).

Backends are protocols with two implementations each:

- **Subprocess helpers (production).** Operator-supplied helper binaries
  (typically small sd.cpp/llama.cpp-linked wrappers exposing the per-token
  conditioning and latent-decode endpoints that upstream `sd-cli` does not
  expose as standalone modes). The prompt is fed on **stdin**, never argv;
  the helper writes raw float16 rows (text) or PNG bytes (VAE) to stdout-file.
  The model path is the only substituted argv token (`{model}`), and the local
  finisher additionally substitutes `{stop_t}`. Tensor bytes crossing the
  helper boundary are ZTENSOR1.
- **Deterministic stubs (tests/smoke only).** Hash-seeded embeddings and a
  channel-mapping VAE that produce real PNGs offline. The CLI refuses them
  unless `--backend stub --allow-stub-backend` is given explicitly.

Real model files (verified against upstream stable-diffusion.cpp Qwen-Image
2.1 docs, fetched 2026-12-14):

| Component | File | sd-cli flag |
|---|---|---|
| Diffusion (remote GPU node) | `qwen_image_2.1-Q4_K_M.gguf` | `--diffusion-model` |
| Text encoder (this client) | `Qwen3-VL-8B-Instruct-Q4_K_M.gguf` | `--llm` |
| VAE decoder (this client) | `qwen_image_2.1_vae_bf16.safetensors` | `--vae` |

Reference local sanity command from upstream docs (dimensions divisible by
32) loads all three components at once and is only a model sanity check:
the trusted client deliberately never runs it, because split execution is
the privacy boundary.

## Crypto-core loader (Section 1 FFI)

`load_crypto_backend()` discovers the built PyO3 module and validates it
before any use. The frozen contract (§10) names module `zeon_core`
(`Client`/`Session`/`ztensor_build`/...); the Section 1 build currently
present in `../crypto-core/` exports `zeon_crypto` (`Vault`, `Initiator`,
`Responder`, `Session.seal/open`, `bucket_len`). The loader supports both
surfaces strictly:

- `zeon_crypto`: bucket-boundary checks plus a full two-vault handshake
  probe (round-trip must succeed, replay must fail).
- `zeon_core`: contract-surface presence plus a `ztensor_build/parse`
  round-trip probe; sessions are driven via
  `next_outgoing`/`inbound`/`pending_attestation`/`attest_ok` (§6-7).
- A present-but-broken module is a hard `CryptoContractError`. A missing
  module fails closed; there is no development fallback.
  `zeon-client check` reports `crypto_kind`.

With the real `zeon_crypto` build present, even `--loopback` stub runs
exercise the genuine ML-KEM/X25519 handshake and ZEONP AEAD framing through
`ZeonCryptoChannel`/`FakeResponderServer`: see
`tests/test_real_crypto.py`. Details: `docs/crypto-contract.md`.

## Post-quantum tunnels

Both launchers bind traffic to loopback forwards (`127.0.0.1` only: the
socket transport rejects non-loopback hosts) and never place secret material
in argv or the process environment (passphrases stay in ssh-agent/Rosenpass
secret directories/vault files; a scanner asserts this before launch).

**OpenSSH.** `build_ssh_argv` / `SshTunnel` launch:

```bash
ssh -N -L 127.0.0.1:17860:127.0.0.1:7860 \
  -o KexAlgorithms=mlkem768x25519-sha256 \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<pinned> \
  -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes \
  -i <identity> -p 22 zeon@<gpu-host>
```

`mlkem768x25519-sha256` is OpenSSH's hybrid ML-KEM-768 + X25519 key exchange
(default since OpenSSH 10.0, available since 9.9; verified live on this
machine: `ssh -Q kex` lists it, OpenSSH 10.6p2). The launcher checks
`ssh -Q kex` before starting and refuses a binary without the algorithm.
Strict host-key checking against a pinned `known_hosts` file is mandatory.
See <https://openssh.com/pq.html>.

**WireGuard + Rosenpass.** `build_rosenpass_argv` /
`WireGuardRosenpassTunnel` launch the Arch/CachyOS `rp exchange` frontend,
which feeds a fresh post-quantum pre-shared key into WireGuard about every
two minutes:

```bash
rp exchange client.rosenpass-secret dev rosenpass0 \
  listen 127.0.0.1:9999 \
  peer server.rosenpass-public endpoint <gpu-host>:9999 \
  allowed-ips 127.0.0.1/32
```

Secret directories must be `0700` (enforced). Per contract §6.7 ZEONP
security never depends on the tunnel; it is defense in depth. Install on
CachyOS: `sudo pacman -S openssh wireguard-tools rosenpass`.

## Modes

Privacy labels below are the normative contract §11 wordings; the CLI prints
them for every run.

- **Mode A: split inference.** "Worker sees prompt-equivalent embeddings and
  can recompute the output image (0-bit cryptographic privacy)."
  Conditioning goes to one GPU node as `TENSOR_CONDITION`; the node runs
  Euler steps down to the configured early-stop step index (sent via the
  manifest `t` schedule and `STEP_COMMIT` convention) and returns
  `TENSOR_LATENT`; the local CPU finisher completes the final steps before
  local VAE decode.
- **Mode B: 2-party additive secret sharing.** Fixed-point field elements
  over `Z_p`, `p = 2^64 - 59` (contract §5 dtype I64, proofs §7): conditioning
  is split `x = r + (x - r) (mod p)` with fresh uniform `r` per element
  (`secrets`), share 0 to party 1, share 1 to party 2. The channel refuses
  identical endpoints and refuses provider manifests that share
  `operator_id` or a non-null `parent_id`
  (`PROVIDER_NOT_INDEPENDENT`, contract §6.6: Kaggle+Colab style pairs fail
  this check). Output shares are combined locally; linear server transforms
  reconstruct bit-exactly over the field. Full-DiT Mode B feasibility is the
  scoped corner of proofs §7.4: the client does not claim residential-scale
  practicality.
- **Mode C: hardware-attested TEE.** "Hardware-attested (vendor-rooted)
  execution." Before any session/channel is created (hence before any key
  material exists client-side to release), the client fetches a quote bundle
  bound to a fresh nonce: contract §7.2 derivation
  `SHA512("ZEONP1 attest" ‖ h_final ‖ job_id)[0..32]` for ZEONP-bound flows:
  with NVIDIA GPU TEE confidential-computing evidence plus an Intel TDX or
  AMD SEV-SNP CPU quote, and verifies: both quotes present, CPU TEE type
  allowed, no debug mode, CPU and GPU measurements equal pinned values
  (`--expected-measurement` / `--expected-gpu-measurement`), security-version
  floor, freshness window (default 300 s), nonce binding, and a vendor-root
  signature via an injected verifier. Any failure raises `AttestationError`
  and aborts with zero channel/key material created and zero tensor bytes
  sent: proven by spies in the test suite. With the `zeon_core` surface the
  same gate additionally drives `attest_ok(sha512(evidence))` /
  `attest_reject()` before `FINISHED_CLIENT`. No signature verifier
  configured means fail-closed by design; `--allow-stub-attestation` exists
  solely for loopback smoke tests.

## CLI

```bash
# prerequisites (crypto kind, sd-cli/llama-cli, rp/wg, PQ kex, model files)
zeon-client check

# dry-run tunnel argv (no secrets are ever printed: there are none in argv)
zeon-client tunnel ssh --dry-run --host gpu.internal --known-hosts ~/.ssh/known_hosts
zeon-client tunnel wireguard --dry-run --secret-dir ./client.rosenpass-secret \
  --peer-public-dir ./server.rosenpass-public --endpoint-host 127.0.0.1

# Mode A over a loopback tunnel forward; prompt via stdin stays out of /proc
printf '%s' "$PROMPT" | zeon-client run --mode a \
  --backend subprocess --text-helper ./te-helper --vae-helper ./vae-helper \
  --local-finisher-helper ./finish-helper \
  --text-model ~/models/Qwen3VL-8B-Instruct-Q4_K_M.gguf \
  --vae-model ~/models/qwen_image_2.1_vae_bf16.safetensors \
  --endpoint 127.0.0.1:17860 --early-stop-t 5 --output ~/out.png

# offline smoke test: stub backends + in-process fake diffusion endpoints
# (with a built crypto-core these still run the real ZEONP handshake in-process)
zeon-client run --mode b --backend stub --allow-stub-backend --loopback \
  --prompt "a red cat" --fixed-tokens 16 --embedding-dim 8 --output /tmp/out.png
```

Prompts are accepted via `--prompt-file` or stdin as well as `--prompt`;
stdin/file are recommended so prompts do not appear in `/proc/<pid>/cmdline`.

## Install on CachyOS

```bash
sudo pacman -S python python-pip openssh wireguard-tools rosenpass
cd client-cachyos
python3 -m venv .venv --system-site-packages
.venv/bin/pip install -e ".[dev]"
```

Build the crypto-core module in `../crypto-core/` (`maturin develop`, see its
README) and this client discovers it automatically via
`../crypto-core/.venv/.../site-packages`. Runtime needs just `numpy` +
`Pillow` (system packages on CachyOS).

## Tests

```bash
cd client-cachyos
python3 -m pytest
```

The suite covers: sequential memory cleanup and buffer wiping (including
failure paths), fixed-token padding invariance, ZTENSOR1 framing (CRC-32C
contract known-answer, SHA-256 tamper rejection, dtype/rank rules, raw
payload proof backed by an AST scan for banned deserialization loaders),
JOB_MANIFEST/`t`-schedule validation and provider independence, Mode A
early-stop routing, Mode B field reconstruction over `Z_p` and endpoint /
provider independence, Mode C attestation acceptance and per-field rejection
with proof that no channel is created on failure, SSH/WireGuard argv
hardening and loopback-only socket transport, crypto-loader enforcement for
both FFI surfaces (including a live handshake against the real built
`zeon_crypto` module and tamper rejection through the client channel),
subprocess backends driven by real helper processes, and the CLI end-to-end
in all three modes. Real model weights and a live GPU/TEE endpoint are not
required: production subprocess helpers and the Mode C vendor verifier are
operator-injected boundaries, exercised in tests by equivalent fakes.

## Known boundaries

- Upstream `sd-cli` has no standalone per-token text-encoding or VAE-only
  decode mode (verified against current docs), hence the operator-supplied
  helper-protocol backends rather than a fabricated `sd-cli` invocation.
- The `zeon_crypto` build's session framing and the other sections' worker
  protocol are parallel-build artefacts; this client follows the frozen
  contract document (`contracts/interface.md`) for wire formats, manifest,
  and labelling, and adapts both FFI surfaces rather than silently assuming
  either. Socket-mode interop with a worker requires that worker to speak
  the same channel (ZEONP session + length-prefixed stream framing here).
- Socket-mode sessions need credentials provisioned to both sides (client
  vault + pinned peer fingerprint for `zeon_crypto`; PeerConfig/job-context
  JSON for `zeon_core`).
  Mode C's attestation-gated channel factory is the production key-release
  point.
- The vendor-root signature check for Mode C is injected; the bundled
  `HmacSignatureVerifier` is for tests/stub mode only and is never selected
  for socket attestation.
