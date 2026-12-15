# Third-party licenses

ZeroStudio is an unofficial independent project built on the MIT-licensed
source code of T3 Code (`pingdotgg/t3code`). It is not affiliated with or
endorsed by T3 Tools, Inc. Exact upstream commits are recorded in
`UPSTREAM_VERSIONS.md`.

| Component | Source | License | Where the text lives |
| --- | --- | --- | --- |
| T3 Code (core-ui base) | pingdotgg/t3code | MIT (source code only; upstream trademarks not included) | `core-ui/LICENSE`, reproduced in `LICENSE-MIT` |
| T3 Code npm dependencies | various | MIT / Apache-2.0 / BSD family per package | `core-ui/third-party-licenses/` (upstream-generated notices, preserved verbatim) |
| harness2 | google-research/harness2 | Apache-2.0 | `harness-engine/LICENSE`, reproduced in `LICENSE-APACHE` |
| ik_llama.cpp / llama.cpp / ggml | ikawrakow/ik_llama.cpp | MIT | `zero-engine/upstream/LICENSE`, reproduced in `LICENSE-MIT` |
| liboqs (vendored via oqs-sys) | open-quantum-safe/liboqs | MIT | `privacy-core/crypto-core/vendor/oqs-sys/liboqs/` (preserved with the vendored tree) |
| ZeonEncryption privacy-core | local audited project | MIT OR Apache-2.0 (recipient's choice) | `LICENSE-MIT`, `LICENSE-APACHE`; per-file SPDX headers preserved |
| Rust crates (serde, serde_json, …) | crates.io | MIT / Apache-2.0 | recorded in each `Cargo.lock` |
| Relay Z brand assets | ZeonEncryption studio assets | project branding (MIT OR Apache-2.0 code terms) | `core-ui/assets/`, `core-ui/apps/web/public/` |

Build-time and test-only dependencies are documented in the manifests of each
component (`core-ui/package.json` / `pnpm-workspace.yaml`, the `Cargo.toml`
files under `zero-engine/` and `harness-engine/harness-bridge/`, and
`privacy-core/*/pyproject.toml`).
