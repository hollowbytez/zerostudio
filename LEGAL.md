# Legal and policy notices

## Unofficial fork disclaimer (T3 Code)

ZeroStudio is an unofficial independent project built on the MIT-licensed
source code of T3 Code (`pingdotgg/t3code`, copyright T3 Tools Inc., see
`core-ui/LICENSE`). ZeroStudio is not affiliated with, endorsed by, sponsored
by, or maintained by T3 Tools, Inc.

Consistent with the upstream trademark policy (`core-ui/TRADEMARK.md`):

- All T3 Code names, wordmarks, logos, and application icons were removed and
  replaced with ZeroStudio branding, including window titles, the CLI binary
  (`zero`), desktop bundle identifiers (`com.hollowbytez.zerostudio`), and
  every app icon / favicon.
- References to the upstream project that remain are strictly factual
  attribution statements (this file, `NOTICE`, `THIRD_PARTY_LICENSES.md`,
  `UPSTREAM_VERSIONS.md`, and the in-app Settings → About & Credits screen).
- The upstream MIT copyright notice is preserved in `core-ui/LICENSE` and
  reproduced in `LICENSE-MIT`, as the MIT License requires.

The MIT License covers upstream source code only. No rights are claimed in
any T3 Tools trademark, and no statement in this tree should be read as
suggesting official status.

## BYOM zero-weight-distribution policy

ZeroStudio is strictly BYOM (bring your own model):

- ZeroStudio contains **no** model downloader, Hugging Face fetcher, weight
  proxy, or bundled weights of any kind.
- Local inference (`zero-engine`) only ever loads `.gguf` files the user
  supplies on their own disk. The `gguf_inspect` tool reads headers of those
  user-supplied files and writes an editable TOML tuning config next to the
  user's other config files.
- Where a required file is missing, the UI may display a plain external
  browser link to a model source (opened in the user's browser). Nothing is
  fetched by ZeroStudio itself.

## Experimental cryptography notice

`privacy-core` implements experimental post-quantum and privacy protocols
(Triple-Hybrid PQ ZEONP transport including ML-KEM-1024, FrodoKEM-1344-SHAKE,
ML-DSA-87 and SLH-DSA-SHAKE-256s; PHANTOM-VEIL constant-rate chaff shaping;
Haystack-32 ambiguity; `MODE_B3` two-party computation with SPDZ MACs; an
Argon2id key vault). These are research/audit artifacts, not a substitute for
an audited production VPN or messaging product. Do not rely on them as the
sole protection for secrets without your own independent review. Provider
independence is enforced in code: `check_provider_independence` rejects
same-operator pairings such as Kaggle + Google Colab with error `0x3002`.

## Third-party licenses

`THIRD_PARTY_LICENSES.md` summarises the license of every bundled component.
Verbatim license texts are preserved in-tree: `core-ui/LICENSE` (MIT),
`core-ui/third-party-licenses/` (dependency notices),
`harness-engine/LICENSE` (Apache-2.0), `zero-engine/upstream/LICENSE` (MIT),
and the `LICENSE-MIT` / `LICENSE-APACHE` files in this directory.

## Distribution

Releases are built locally from this tree with `packaging/build-installers.sh`
and the desktop script described in `MORNING_REPORT.md`. The CI workflow in
`.github/workflows/ci.yml` is this project's own; no part of the build
publishes model weights or phones home.
