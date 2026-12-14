# ZeroStudio

ZeroStudio is an unofficial independent project built on the MIT-licensed source
code of T3 Code (`pingdotgg/t3code`). It is not affiliated with or endorsed by
T3 Tools, Inc. See `LEGAL.md`, `NOTICE`, and `THIRD_PARTY_LICENSES.md`.

ZeroStudio combines four local components:

| Directory | Component |
| --- | --- |
| `core-ui/` | Rebranded T3 Code monorepo (MIT): web UI, Electron desktop app, server/CLI (`zero`), native agent connectors (OpenCode, Antigravity, Codex, Claude Code, ACP) |
| `privacy-core/` | Audited ZeonEncryption engine (MIT OR Apache-2.0): Argon2id API-key vault, Triple-Hybrid Post-Quantum ZEONP transport, PHANTOM-VEIL 64 KB constant-rate chaff, Haystack-32, `MODE_B3` 2PC + SPDZ MACs |
| `harness-engine/` | `google-research/harness2` (Apache-2.0) plus the `harness-bridge` Rust service and a Self-Learning / Skills drawer in the UI |
| `zero-engine/` | Custom-tuned local GGUF inference from `ik_llama.cpp` (MIT), supervised on demand by `zero-engine-ctl` with a native `gguf_inspect` header parser that writes editable per-model TOML configs |

## Privacy model

- **BYOM zero-weight-distribution:** ZeroStudio never downloads, proxies, or
  distributes AI model weights. Local models are `.gguf` files you supply
  yourself (for example under `~/models/`). The UI may show plain external
  browser links to model sources; there is no downloader anywhere in the tree.
- **Hide Mode:** closed-source APIs (Claude, Codex, BYOK) only ever receive
  wire TLS — the provider sees the prompt. A single cloud GPU (Kaggle or
  Colab) routes through Triple-Hybrid PQ ZEONP + 64 KB chaff + Haystack-32.
  Two independent cloud GPUs (Kaggle + a non-Google GPU) route through
  `MODE_B3` two-server 2PC with SPDZ MAC verification. Pairing Kaggle with
  Google Colab is hard-blocked by `check_provider_independence` (`0x3002`)
  because both share the same operator, which would break party independence.
- **Zero idle footprint:** `zero-engine-server` is spawned strictly on demand
  at `nice -n 10`, serves an OpenAI-compatible loopback API on `127.0.0.1`,
  and auto-unloads after 5 minutes of inactivity (configurable).

## Build and run (local only)

```bash
# Desktop / web development (from core-ui/)
cd core-ui
pnpm install --no-frozen-lockfile
pnpm dev:web          # web UI
pnpm dev:desktop      # Electron desktop app

# Local engine (from zero-engine/)
cargo build --release --manifest-path gguf-inspect/Cargo.toml
cargo build --release --manifest-path zero-engine-ctl/Cargo.toml
/path/to/zero-engine-ctl detect ~/models/your-model.gguf
/path/to/zero-engine-ctl serve --config ~/.config/zerostudio/models/your-model.toml

# Self-learning bridge (from harness-engine/)
cargo run --release --manifest-path harness-bridge/Cargo.toml   # 127.0.0.1:47831

# Privacy core tests
cargo test --release --manifest-path privacy-core/crypto-core/Cargo.toml
python3 -m pytest privacy-core/redteam-suite privacy-core/worker-ram/tests privacy-core/client-cachyos/tests
```

Installers built from this tree are written to `dist/` (AppImage, Arch package,
and a `.deb` when the packager is available). See `packaging/` for the
`PKGBUILD` and AppImage assembly script.

## Layout of generated state

- Model configs: `~/.config/zerostudio/models/<model>.toml`
- Harness skills: `~/.local/share/zerostudio/harness/skills/<skill>/SKILL.md`
- Supervisor state: `~/.local/share/zerostudio/zero-engine/state.json`

## Legal

`LEGAL.md` documents the unofficial-fork trademark posture, the BYOM policy,
and the experimental-cryptography notice. `UPSTREAM_VERSIONS.md` records the
exact upstream commits merged. This repository is local-only: it has no remote
and no CI workflows by design.
