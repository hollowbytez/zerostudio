# Build report

This tree was assembled in one overnight unattended build, then fixed up and
checked again before publishing. It is a build record, not a product
document. Product docs live in `README.md` and `LEGAL.md`.

## Run it

```bash
./dist/ZeroStudio-0.1.16-x86_64.AppImage
```

From source instead: `cd core-ui && pnpm dev:desktop`.

## What came from where

| Part | Source | Commit | License | Here |
| --- | --- | --- | --- | --- |
| UI, desktop app, server | `pingdotgg/t3code` | `f61d8197515cdbd18b82ed4f7a00ac8eeb54b52a` | MIT | `core-ui/` |
| Self-learning harness | `google-research/harness2` | `6868817518876de8fd170c6a8354daca273b6191` | Apache-2.0 | `harness-engine/` |
| Local inference | `ikawrakow/ik_llama.cpp` | `cbccaf356e139553a06ad11f0ff22e77378ab524` | MIT | `zero-engine/upstream/` |
| Privacy engine | ZeonEncryption (local audited tree) | — | MIT OR Apache-2.0 | `privacy-core/` |

`ik_llama.cpp` built cleanly on this machine, so the plain `llama.cpp`
fallback was not needed.

## What we added on top

- A full rebrand of the T3 Code tree to ZeroStudio: names, window titles,
  icons (Relay Z marks), the `zero` CLI, and the desktop bundle ID.
  Attribution to the upstream project stays where the license and trademark
  policy require it (README, NOTICE, LEGAL.md, About & Credits in the app).
- `zero-engine/gguf-inspect`: reads GGUF headers natively and writes a
  per-model TOML config tuned to the host.
- `zero-engine/zero-engine-ctl`: starts the local server on demand at
  `nice -n 10`, proxies an OpenAI-compatible API on loopback, and unloads
  after five idle minutes.
- `harness-engine/harness-bridge`: receives thread/tool/correction events,
  turns them into editable `SKILL.md` files, and serves prompt injection
  back to the UI. The Skills drawer in Settings exposes all of it.
- Settings → Providers additions: BYOK hub (keys encrypted before storage),
  Kaggle/Colab session cards, the Hide Mode shield with per-route privacy
  badges and the `0x3002` same-operator block, and the local BYOM card.
- Desktop (Electron) AppImage and `.deb`, a `makepkg` package, and a small
  launcher package. Sources in `packaging/`.

## Checks, as run

| Check | Result |
| --- | --- |
| `cargo test --release` in `privacy-core/crypto-core` | 64 passed, 0 failed |
| `maturin develop --release` + Python smoke test | ok (`zeon_core python smoke ok`) |
| `pytest` over client, worker, and redteam suites | 198 passed, 3 skipped (old `zeon_crypto` surface), 0 failed |
| `cargo test --release` for gguf-inspect, ctl, bridge | 4 + 5 + 4 passed, including a live bridge start/stop test against a real supervisor process |
| `pnpm install`, web build, server build, desktop build | all succeeded |
| `vp check` (format, lint, types) | format clean on 9,264 files; lint/types clean in every per-area slice (one full run kept hitting host tool timeouts, which is why it was sliced) |
| Live smokes | server served the UI; bridge synthesized a skill from a posted error; supervisor spawned the 8B model on demand, answered a chat request through the proxy, and unloaded |

One inconsistency worth knowing about: the gated pytest count (198) only
reaches the documented number because `privacy-core/deploy/` was copied
alongside the five specified directories. Without it, five
deploy-artifact tests skip. It is 36 KB of scripts and unit files, so it
stays.

## Decisions worth recording

- The rebrand renamed workspace packages too (`@t3tools/*` → `@zerostudio/*`),
  including both sides of every import, plus 390 internal span names. Renaming
  only display strings would have left the tree half-renamed and broken.
- BYOK keys are encrypted in the browser (AES-256-GCM, PBKDF2 key) before
  storage. The UI cannot call the Rust vault directly; the privacy-core
  Argon2id vault remains the server-side store for transport keys. The UI
  copy says exactly this.
- Harness events come from the central command hook (failures), from
  successful thread commands, and from a “Teach a correction” form in the
  drawer. Prompt injection is served at `GET /prompt-injection`; appending
  it to live provider system prompts server-side is the remaining last mile
  and is not claimed as done.
- The upstream harness2 Python package needs Python < 3.14 and this machine
  has 3.14, so the Rust bridge is the working path. The Python tree is
  vendored intact either way.
- `gguf_inspect` first mapped `general.file_type` with ggml tensor names.
  A real 8B file exposed that: the value is the `llama_ftype` enum
  (15 = Q4_K_M). Fixed in Rust and TypeScript against `llama.h`. Files that
  lack parameter-count metadata report `unknown` instead of a guess.
- The desktop build needed ImageMagick (only for `-version` probes and icon
  resizes), a `t3#build` task-graph fix, a pnpm probe fix under restricted
  `PATH`, a disk-backed `TMPDIR` (`/tmp` tmpfs filled up), and a glibc
  ceiling override (`ZEROSTUDIO_GLIBC_CEILING=2.44`, default still 2.39)
  because the prebuilt `node-pty` needs GLIBC_2.42. The Electron artifacts
  therefore want glibc ≥ 2.42. The launcher package does not.
- Passwordless `sudo` was expected but not configured in the session, so
  system packages were not installed with it. The ImageMagick shim used for
  the build (PIL-backed `-version`/`-resize`) is a local build aid in a
  scratch directory, not part of this repo.
- Publishing hygiene: `core-ui/.repos/` (24k files, 241 MB of reference
  clones) and the compiled `zero-engine-server` binary were untracked.
  Tracked file count went from 39,855 to about 15.4k. The one CI helper
  file the scripts typecheck against was vendored into `core-ui/scripts/`
  so the tree has no `.github/` leftovers from upstream imports (the
  workflow in `.github/workflows/ci.yml` is ours).
- The `localhost-key.pem` under `apps/server/src/peer/fixtures/` is an
  upstream throwaway test key, flagged by secret scanners. It is a fixture,
  not a credential.
- Self-update and npm-release endpoints inside the inherited code still
  name upstream release infrastructure. Nothing publishes anywhere; turn
  those paths off before any public release that is not meant to update
  from upstream.

## Known limits

- Local inference here is CPU-only (Broadwell i5, about 1.1–1.7 prompt
  tokens/s with the 8B model at small context). The auto config for that
  model honestly says `oom_risk = "high"` at ctx 2048 on 8 GB RAM.
- Kaggle/Colab cards detect the installed CLIs and prepare `/dev/shm`
  RAM-only sessions, but no live cloud kernel was run during the build:
  neither account has auth files on this machine.
- The tree is large. A first push will move a few hundred megabytes of
  history (two checkpoints). If you would rather publish a single squashed
  commit, an orphan branch does that cleanly.
