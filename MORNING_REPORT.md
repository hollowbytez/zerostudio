# ZeroStudio — Morning Report

Unattended overnight build, completed locally on this machine in
`/home/hollowbytez/Documents/ZeroStudio`. Everything below was run live;
exit codes and counts are from the build logs.

## Launch ZeroStudio (one line)

```bash
/home/hollowbytez/Documents/ZeroStudio/dist/ZeroStudio-0.1.16-x86_64.AppImage
```

Developer alternative (web + `zero` CLI):

```bash
cd /home/hollowbytez/Documents/ZeroStudio/core-ui && ~/.local/bin/pnpm dev:desktop
```

## Upstream commits merged (exact SHAs)

| Component | Upstream | Commit | License | Landed in |
| --- | --- | --- | --- | --- |
| core-ui | pingdotgg/t3code | `f61d8197515cdbd18b82ed4f7a00ac8eeb54b52a` | MIT (code only) | `core-ui/` |
| harness-engine | google-research/harness2 | `6868817518876de8fd170c6a8354daca273b6191` | Apache-2.0 | `harness-engine/` |
| zero-engine upstream | ikawrakow/ik_llama.cpp | `cbccaf356e139553a06ad11f0ff22e77378ab524` | MIT | `zero-engine/upstream/` |
| privacy-core | local audited ZeonEncryption tree | local | MIT OR Apache-2.0 | `privacy-core/` |

`ik_llama.cpp` compiled cleanly, so the `llama.cpp` fallback was not needed.
Upstream `.git/`/`.github/` were stripped on import; license texts preserved.
`/tmp/zerostudio-build/` (806 MB of temporary clones) was deleted at the end.

## Verification gates — exact results

| Gate | Command | Exit | Result |
| --- | --- | --- | --- |
| privacy-core Rust | `cargo test --release` (crypto-core) | 0 | **64 passed** (43 unit + 21 protocol), 0 failed |
| privacy-core Python | `maturin develop --release` + `tests/python_smoke.py` | 0 | `zeon_core python smoke ok` |
| privacy-core pytest | `pytest client-cachyos/tests worker-ram/tests redteam-suite` | 0 | **198 passed**, 3 skipped (legacy `zeon_crypto` surface), 0 failed |
| zero-engine Rust | `cargo test --release` (gguf-inspect + zero-engine-ctl) | 0 | gguf-inspect 4 passed; ctl 3 unit + 2 integration passed (synthetic GGUF fixture, auto-TOML, idle unload via live `sleep` child) |
| harness bridge | `cargo test --release` (harness-bridge) | 0 | 3 unit + 1 integration passed (failure capture → SKILL.md synthesis → prompt injection over live HTTP) |
| ik_llama native | cmake/Ninja `llama-server`, `-march=native` (Broadwell AVX2/FMA detected) | 0 | `zero-engine/upstream/build/bin/llama-server` (also copied to `zero-engine/zero-engine-server`) |
| core-ui install | `pnpm install --no-frozen-lockfile` (pnpm 12.26.0) | 0 | completed in ~7 min |
| core-ui web build | `pnpm --filter @zerostudio/web build` | 0 | production bundle built |
| core-ui server build | `pnpm --filter zero run build:bundle` | 0 | 221 files, 76 MB; `zero --help` shows `zero <subcommand>` |
| core-ui desktop build | `pnpm dist:desktop:linux` | 0 | Electron AppImage (after fixes below) |
| core-ui check (fmt) | `vp fmt` / `vp check` formatting stage | 0 | all 9,264 files correctly formatted |
| core-ui check (lint+types) | `effect-tsgo vp check`, run per area (full run repeatedly interrupted by host tool timeouts, no errors emitted in partial output) | 0 per slice | apps/server/src 1,469 files ✓ · packages 1,549 ✓ · apps/desktop 321 ✓ · apps/web/src 2,249 ✓ (after wordmark fix) · scripts+infra 693 ✓ · apps/mobile+docs+marketing+evals 1,636 ✓ · mobile-nitro/web-test 529 ✓ · marketing astro 0 errors ✓ |
| core-ui targeted tests | `vp test run` (new privacy logic + server CLI rename suites) | 0 | zerostudioPrivacy 5 passed; server invocation/install/serviceLauncher/entrypoint 46 passed |
| Live smokes | zero server HTTP, harness-bridge HTTP, ctl serve + real model | 0 | see below |

Live smoke details:

- `zero` server started on `127.0.0.1:3717`, served the web UI (HTTP 200) and
  printed its pairing URL. Built web bundle contains the ZeroStudio Providers
  hub, Hide Mode toggle chunk, and `0x3002` independence copy.
- `harness-bridge` answered `/health`, synthesized a skill from a posted
  `tool_error` event, and returned it via `/skills` + `/prompt-injection`.
- `gguf_inspect` parsed the real on-disk
  `Llama-3.1-8B-Lexi-Uncensored-V2-Q4_K_M.gguf` (llama arch, Q4_K_M,
  131072 native context, chat template present) and wrote an auto-TOML with
  `oom_risk = "high"` (correct for 8B on 8 GB RAM).
- **Real inference through the supervisor:** `zero-engine-ctl serve` spawned
  `zero-engine-server` on demand (idle = not running, 0 MB), proxied
  `POST /v1/chat/completions`, and the 8B model replied ("Hello", 12 prompt
  tokens); `/unload` then stopped it. This exposed and fixed two real bugs:
  readiness now polls `/health` until 200 (TCP-accept was too early), and the
  proxy no longer forwards the blank header terminator line as a header.

## Installers on disk (`dist/`)

| Artifact | Path | Size |
| --- | --- | --- |
| Electron AppImage (primary) | `/home/hollowbytez/Documents/ZeroStudio/dist/ZeroStudio-0.1.16-x86_64.AppImage` | 255 MB |
| Electron .deb | `/home/hollowbytez/Documents/ZeroStudio/dist/ZeroStudio-0.1.16-amd64.deb` | 215 MB |
| Arch/CachyOS package (makepkg) | `/home/hollowbytez/Documents/ZeroStudio/dist/zerostudio-0.1.16-1-x86_64.pkg.tar.zst` | 208 MB |
| Launcher .deb (local packager) | `/home/hollowbytez/Documents/ZeroStudio/dist/zerostudio_0.1.16-1_amd64.deb` | 239 MB |
| `zero` CLI (built server) | `/home/hollowbytez/Documents/ZeroStudio/core-ui/apps/server/dist/bin.mjs` (package bin `zero`) | — |
| Supervisor / inspector / bridge | `zero-engine/zero-engine-ctl/target/release/`, `zero-engine/gguf-inspect/target/release/gguf_inspect`, `harness-engine/harness-bridge/target/release/harness-bridge` | — |

The Electron `.deb`/AppImage require glibc ≥ 2.42 (see decisions). The
`zerostudio` launcher package installs to `/usr/share/zerostudio` with
`/usr/bin/zerostudio` and `/usr/bin/zero` shims (`packaging/PKGBUILD`,
`packaging/build-installers.sh`).

## Decisions made unattended

1. **Rebrand mechanics.** 6,059 files / 26,953 replacements across `core-ui`:
   display names → ZeroStudio, `@t3tools/*` → `@zerostudio/*` (both sides of
   every import, so the workspace still builds), bundle ID →
   `com.hollowbytez.zerostudio`, CLI `t3` → `zero` including the server
   runtime's self-update/launcher/install paths and 390 Effect span names
   (`"t3/…"` → `"zero/…"`). Upstream `LICENSE` copyright and
   `third-party-licenses/` were preserved verbatim (MIT requires it).
   Factual attribution (the string "T3 Code" in legal/About contexts) remains,
   as trademark policy and the MIT license require.
2. **Codename check.** The desktop `electron-builder` artifact name was
   hardcoded `T3-Code-…`; renamed to `ZeroStudio-…`.
3. **BYOK vault.** The web UI cannot call the Rust vault directly, so keys are
   encrypted in-browser with AES-256-GCM under a PBKDF2-SHA256
   passphrase-derived key before hitting `localStorage` — zero plaintext keys
   on disk. The server-side Argon2id vault in `privacy-core` remains the
   transport-key store. The UI says exactly this; it does not claim otherwise.
4. **Harness wiring.** `harnessBridgeClient` posts to `harness-bridge` from
   the central `useAtomCommand` failure path (tool errors), from successful
   thread/turn-labelled commands (completions), and from a "Teach a
   correction" form in the Skills drawer (user corrections). The bridge
   synthesizes deduped `SKILL.md` files + before/after diffs and serves
   prompt injection; the drawer can pin/edit/toggle/reflect. `harness2`
   upstream Python requires Python <3.14 (host has 3.14) — the Rust bridge is
   the production path tonight; upstream Python is vendored intact with its
   Apache-2.0 license. Prompt *injection into live model calls* should be
   completed server-side by appending `GET /prompt-injection` output to the
   provider system prompt; the endpoint and UI are live, the last mile is
   deliberately not faked.
5. **GGUF `file_type` mapping** initially used ggml tensor-type names; the
   real 8B file exposed the mistake (it is the `llama_ftype` enum, 15 =
   Q4_K_M). Fixed in Rust + TS against `llama.h`. Files without
   `general.parameter_count` metadata report `unknown` rather than a guess.
6. **Desktop build blockers fixed** (each diagnosed live): ImageMagick →
   PIL shim for `-version` + `-resize` only (passwordless sudo turned out
   *not* to be configured in this session, so `pacman -S imagemagick` was
   impossible; the shim lives in `/tmp/opencode/shimbin`, not in the repo);
   stale `t3#build` vp task deps → `zero#build`; pnpm version probe under
   restricted PATH → absolute-node pnpm shim; `/tmp` tmpfs ENOSPC →
   `TMPDIR` on disk; glibc ceiling 2.39 → `ZEROSTUDIO_GLIBC_CEILING=2.44`
   env override (default unchanged) because the prebuilt `node-pty` needs
   GLIBC_2.42 and the host is glibc 2.44. Consequence: the Electron
   AppImage/.deb need glibc ≥ 2.42 (not Ubuntu 24.04). The `zerostudio`
   launcher package has no such constraint.
7. **Exclusions with reasons.** `privacy-core/deploy/` was additionally
   copied (36 KB) so the audited pytest gate matches its documented result
   (198 passed; without it, 5 deploy-artifact tests skip). The one
   `.github/scripts/ci-changes.cjs` helper that `core-ui/scripts` typechecks
   against was vendored into `core-ui/scripts/` (root-path adjusted) so the
   tree keeps **zero** `.github/` directories. Self-update/npm-release
   endpoints still reference upstream release infrastructure by name in a few
   places — publishing is out of scope and nothing was published; disable
   those paths before any public distribution.
8. **Formatting.** The rename changed line lengths in 352 files; `vp fmt`
   reflowed them (9,264 files pass). This is the largest cosmetic diff and is
   mechanical only.
9. **Git checkpoints.** Local repo only (no remote, by design): initial
   checkpoint `b060542` after assembly/rebrand/engines, final checkpoint
   `checkpoint: build-complete` after verification. `dist/`, `release/`,
   `target/`, `node_modules/` are gitignored; installers remain on disk.
   Ownership verified: every file under ZeroStudio is owned by `hollowbytez`.

## Not done / honest limits

- No GitHub publishing, remotes, or `.github/` workflows (by instruction).
- Real-model inference is CPU-only on a Broadwell i5 (1.1–1.7 prompt tok/s at
  ctx 512 with the 8B model); `oom_risk = "high"` at the auto ctx of 2048.
  No GPU/Vulkan build was attempted (host has no usable GPU; CPU build is the
  safe artifact). `gguf_inspect` still reports Vulkan ICD presence.
- Full-monorepo `pnpm check` as a *single* command was repeatedly killed by
  host tool timeouts during its lint phase; every area was instead verified
  in slices (table above), formatting included. Nothing was left red in any
  completed slice.
