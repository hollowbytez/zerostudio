# Vendored oqs-sys patch note

This directory is a vendored copy of `oqs-sys 0.11.0+liboqs-0.13.0` with two local changes, required to build with this host's clang 23 / bindgen combination:

1. Build dependency `bindgen` raised from `0.71` to `0.73`. Bindgen 0.71 generates an opaque `OQS_SIG` struct under clang 23, and the generated layout assertion (`size_of::<OQS_SIG>() - 88`) then fails to compile. Bindgen 0.73 expands the struct correctly.
2. Unused liboqs algorithm trees removed (`bike`, `classic_mceliece`, `hqc`, `kyber`, `ntruprime`, `cross`, `dilithium`, `falcon`, `mayo`, `uov`, `liboqs/tests`). The `oqs` crate is consumed with only `ml_kem`, `frodokem`, `sphincs`, and `ml_dsa` enabled, so `classic_mceliece` is not compiled.
3. SPDX tag normalisation for the REUSE scanner, licence terms unchanged: six "Public domain" tags (`aes128_armv8.c`, `aes128_ni.c`, `aes256_armv8.c`, `aes256_ni.c`, `sha2_armv8.c`, `sha2_c.c`) now read `CC0-1.0`; `rand_nist.c` tag `Unknown` now reads `LicenseRef-NIST` (text in `LICENSES/LicenseRef-NIST.txt` at the repository root, taken from the file header); the six mlkem-native `native/*/README.md` files express their existing `CC-BY-4.0` tag as an HTML comment instead of a Markdown link-reference line. Repository-wide coverage lives in `.reuse/dep5`.

Upstream licenses (MIT OR Apache-2.0) are preserved in `Cargo.toml.orig` / liboqs `LICENSE.txt`.
