# Upstream versions

Exact upstream commit SHAs merged into this tree. All three upstreams were
cloned shallowly into a temporary build directory, their `.git/` and `.github/`
contents were stripped on import, and the temporary clones were deleted after
the build. License files were preserved (see `LICENSE-MIT`, `LICENSE-APACHE`,
`NOTICE`, and `THIRD_PARTY_LICENSES.md`).

| Component | Upstream repository | Commit SHA | License | Imported to |
| --- | --- | --- | --- | --- |
| core-ui | https://github.com/pingdotgg/t3code | `f61d8197515cdbd18b82ed4f7a00c8eeb54b52a` | MIT (code only; upstream trademarks excluded) | `core-ui/` |
| harness-engine | https://github.com/google-research/harness2 | `6868817518876de8fd170c6a8354daca273b6191` | Apache-2.0 | `harness-engine/` |
| zero-engine upstream | https://github.com/ikawrakow/ik_llama.cpp | `cbccaf356e139553a06ad11f0ff22e77378ab524` | MIT | `zero-engine/upstream/` |
| privacy-core | local audited tree (ZeonEncryption `crypto-core`, `client-cachyos`, `worker-ram`, `contracts`, `redteam-suite`), copied read-only | n/a (local project, MIT OR Apache-2.0) | MIT OR Apache-2.0 | `privacy-core/` |

Notes:

- The `ik_llama.cpp` fork compiled successfully on this host, so the
  `ggml-org/llama.cpp` fallback was not needed.
- `privacy-core/crypto-core/vendor/oqs-sys` and its clang patch were copied
  intact from the audited tree. Build artifacts (`target/`, `.venv/`) from the
  source tree were not copied.
- Brand marks (Relay Z vector and PNG icons) were copied from the local
  ZeonEncryption studio brand assets and applied across app icons, favicons,
  and desktop bundles in `core-ui/`.
