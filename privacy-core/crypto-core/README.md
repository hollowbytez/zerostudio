# zeon-core (crypto-core)

ZEONP1 post-quantum transport core in Rust with PyO3 Python bindings (`zeon_core`),
implementing the frozen contract in `/contracts/interface.md` and
`/contracts/schema.json`:

- ML-KEM-1024 (FIPS 203) + X25519 hybrid handshake with ML-DSA-87 (FIPS 204, empty
  context) signatures, pinned peer configs (no TOFU), SHA-512 transcript hashing, and
  HKDF-SHA-512 key derivation exactly per contract §6.
- ChaCha20-Poly1305 framing per contract §4: 64-byte `ZEON` header with CRC-32C,
  directional epochs, `dir || epoch24BE || seq64BE` nonces, power-of-two plaintext
  buckets, fragmentation (§4.8), chaff (§4.7), and sender-side epoch ratcheting at
  `REKEY_FRAME_LIMIT` (§6.5).
- Argon2id local vault per contract §7.4: 96-byte `ZVLT` file, profiles A/B, wrapped
  master key, HKDF entry subkeys wrapping identity seeds as `IdentityKeyEntry` JSON.
- ZTENSOR1 framing per contract §5, and the §10.1 PyO3 surface (`Client`, `Worker`,
  `Session`, `TensorInfo`, `ZeonError` with stable §10.3 codes, `argon2id_derive`,
  `vault_create`, `ztensor_build`, `ztensor_parse`) plus §10.2 provider-call helpers
  in Rust (`provider::provider_*`).

## Build and test

```sh
cargo build --release
cargo test --release

python3 -m venv .venv
.venv/bin/pip install maturin
.venv/bin/maturin develop --release
.venv/bin/python tests/python_smoke.py
```

## Handshake (contract §6)

One handshake per (channel, job) with fresh client-side, per-job ephemerals:

1. `HELLO_CLIENT` (plain, seq 0): `job_id || client_eph_x25519 || client_eph_mlkem_pk ||
   client_nonce || client_static_x25519_pk || worker_static_expected || prologue_hash`.
   The prologue (§6.2) binds `LP("ZEONP1")`, version, mode, `job_id`,
   `manifest_sha512`, `provider_manifest_sha512`, TEE policy hash (zeros if none), and
   both node ids.
2. `HELLO_SERVER` (plain, seq 0): `job_id || server_eph_x25519 || mlkem_ct ||
   server_nonce || server_static_x25519_pk || provider_manifest_sha512 ||
   attestation_evidence_sha512 || format || reserved[3] || mldsa87_sig`, where the
   signature covers `LP("ZEONP1 server-hello") || h_pre` and
   `h_pre = SHA512(LP(prologue) || LP(hello_client) || LP(hello_server_without_sig))`.
   The client verifies every pinned field against its `PeerConfig` (no TOFU), then
   decapsulates with the per-job ML-KEM key.
3. Shared secrets in fixed order: `ss_kem || ss_ee || ss_se || ss_es || ss_ss`
   (all-zero X25519 outputs abort with `X25519_BAD_POINT`). `PRK =
   HKDF-Extract(0x00*64, IKM)`, `h_final = SHA512(LP(h_pre) || LP(sig))`,
   `ck_0 = HKDF-Expand(PRK, "ZEONP1 ck0" || h_final, 64)`, and directional epoch keys
   `HKDF-Expand(ck_epoch, "ZEONP1 dir" || dir || epoch_u32BE || h_final, 32)`.
4. `FINISHED_CLIENT` / `FINISHED_SERVER` are the first AEAD frames (seq 1) carrying
   JSON `FinishedPayload` with an ML-DSA-87 signature over
   `LP("ZEONP1 finished-client"|"-worker") || h_final`. Neither side sends or accepts
   application frames before the peer's FINISHED verifies. In Mode C the client does
   not emit `FINISHED_CLIENT` until `attest_ok(...)` succeeds after collecting
   `ATTESTATION_CHUNK` evidence (`ATTEST_WAIT` state; `attest_nonce()` is
   `SHA512("ZEONP1 attest" || h_final || job_id)[0..32]` per §7.2 for the provider's
   `verify_attestation` callback). Ephemeral private keys, PRK material, and prior
   chain keys are zeroized on derivation, close, and drop.

Mode A/B/C and both channels (C↔W dirs 0/1, S0↔S1 dirs 2/3) share the same state
machine with the role/channel pair validated at construction (`MODE_NOT_ALLOWED`).

## Framing (contract §4)

Header (64 B, LE): magic `ZEON`, version, msg_type, flags
(`PADDED|CHAFF|FRAGMENTED|HANDSHAKE_PLAIN`, upper bits zero), mode, `total_len`,
`job_id`, random `frame_id`, `send_seq`, `epoch`, `dir`, zero reserved, CRC-32C over
bytes 0..60. Receivers validate the header (including `total_len` bounds and bucket
shape for AEAD frames) before allocating the body. The whole header is the AEAD AAD.
Plaintext is `u32LE(real_len) || real || CSPRNG pad` extended to a power-of-two bucket
in `[256, 1 MiB]`; the wire length therefore leaks only the bucket. Sequences are
strictly consecutive per (direction, epoch): replays, reordering, and gaps are fatal
(`SEQ_MISMATCH`), and AEAD failure closes the session (`AEAD_AUTH_FAIL`), per §4.6.
Chaff (`0xFF`, `PADDED|CHAFF`) consumes sequence numbers like any frame and is
discarded after decryption; `set_chaff_every(n)`/`take_chaff()` on `Session` emit a
fixed-size chaff frame after every `n` data frames. Oversize FRAG payloads are split
by `Session::seal` into `FRAG_HEADER_LEN`-prefixed chunks (first frame returned,
continuations drained via `next_outgoing()`) and reassembled by the receiver side
before delivery through `inbound()` + `next_inbound()`.

Within a job, the sender advances `epoch` before the frame that would exceed
`REKEY_FRAME_LIMIT`: `ck_{e+1} = HKDF-Expand(ck_e, "ZEONP1 ratchet" || (e+1)u32BE ||
h_final, 64)`, wiping `ck_e`. Receivers accept `epoch+1` at any boundary. Fresh
per-job handshakes provide per-job forward secrecy given zeroization.

## Vault (contract §7.4)

96-byte file: `ZVLT || version || profile || 0x13 || tag_len=32 || m_kib || t || p ||
salt(16) || wrap_nonce(12) || wrapped_master(48)`. Profile A is `m=1_048_576, t=1,
p=4`; profile B is `m=65_536, t=3, p=4`. Stored parameters are accepted only under
`p=4 ∧ ((t=1 ∧ m≥2^20) ∨ (t=3 ∧ m≥2^16))` (plus a 2 GiB allocation cap), checked
before Argon2id runs. Salt and wrap nonce come from the OS CSPRNG; passwords enter
only as in-memory API arguments: never environment variables or CLI arguments.
Entry keys are `HKDF-Expand(PRK=master, "ZEONP1 vault entry" || alg_id || key_id,
32)`; wrapped seeds are `IdentityKeyEntry` JSON under ChaCha20-Poly1305 with
`AAD = alg_id || key_id`. Files are written atomically with mode `0600` by the
`vault_create` setup helper; `VaultHandle::unlock`/`lock` manage the master key with
zeroization on lock/drop.

## Python API (contract §10.1)

Module `zeon_core`:

- `Client(config_json)` / `Worker(config_json)` with `unlock_vault(password, vault)`,
  `lock_vault()`, `client_session(job_context_json)` / `worker_session(...)`, and
  `set_provider(obj)`. Config JSON carries the node role/id, own provider/TEE hashes,
  the pinned `PeerConfig` for the peer, and vault-wrapped `identity_entries`.
- `Session`: `state()`, `next_outgoing()`, `pending_attestation()`, `attest_ok(hex)`,
  `attest_reject()`, `inbound(frame)`, `next_inbound()`, `seal(msg_type, payload)`,
  `open(frame) -> (msg_type, payload)`, `export_key(label)`, `close()`, plus chaff
  controls (`set_chaff_every`, `set_chaff_size`, `seal_chaff`, `take_chaff`) and
  `attest_nonce()`.
- `argon2id_derive(password, salt, m_kib, t, p)`, `vault_create(password, profile)`,
  `ztensor_build(dtype, shape, data, flags)`, `ztensor_parse(blob) -> TensorInfo`.
- Setup helpers beyond the §10.1 minimum (used by the smoke test and glue):
  `identity_seeds_generate()`, `identity_publics(x_seed, mldsa_seed)`,
  `vault_wrap_entry(password, vault, alg, key_id, secret)`.
- Failures raise `zeon_core.ZeonError` with integer `code` (§10.3) and string `msg`
  attributes. §10.2 provider callbacks (duck-typed) are invoked through the Rust
  helpers in `zeon_core::provider`; coded provider exceptions (`zeon_code` attribute
  or `ZeonError(code, msg)`) are mapped back with their code preserved.

`Session::inbound` is the primary stream path (it buffers partial frames and queues
handshake, FINISHED, attestation, and application payloads); `Session::open` is a
direct single-frame convenience for application frames and rejects handshake-plain
and incomplete fragmented inputs.

## Hardening

- All secrets (vault master/entries, identity seeds, ephemeral DH/KEM keys, PRK/ck
  chain keys, directional keys, evidence buffer, plaintext pads) sit in zeroizing
  types wiped on drop, close, ratchet, or lock. On Linux, heap secret buffers are
  best-effort `mlock`ed and `MADV_DONTDUMP`ed. Debug output is redacted.
- Fingerprint/session/transcript/signature-adjacent comparisons that gate acceptance
  use constant-time equality (`subtle`); X25519 contributory checks are constant-time.
- Frame, tensor, and vault parsers validate every length against fixed caps before
  allocation and require exact lengths (no truncation/extension acceptance).
- ML-KEM and ML-DSA library lengths are asserted at startup (§12 checklist item 5)
  and fail closed on mismatch.

## Tests

- Unit tests: CRC32C and §4.2 header known-answer vectors, nonce layout, bucket
  boundaries (252/253 B), ZTENSOR1 round-trip/tamper, vault profiles/wrapping/params
  acceptance, ML-DSA-87 sign/verify and seed determinism, handshake flows for Modes
  A/B/C, fragmentation, chaff sequencing, export keys, and fragment rejection.
- Integration tests (`tests/protocol.rs`): bucket wire sizes (336 B at 252 B payload,
  592 B at 253 B, max frame), Mode A manifest hash binding, Mode C attestation gate
  and rejection, Mode B S0↔S1 channel, crafted-input coverage for the §10.3 codes
  (bad magic/version/CRC, frame too large, sequence mismatch, epoch skip, AEAD fail,
  bad padding, unknown type, wrong direction, handshake state, bad X25519 point,
  ML-KEM fail, ML-DSA verify fail, pin mismatch, attestation reject, manifest
  invalid, tensor header/hash invalid, vault params/unwrap, mode not allowed/provider
  not independent), deterministic frame-mutation fuzzing (fresh sessions per
  mutation), and `proptest` invariants for buckets, header round-trips, and tensors.
- Python smoke test (`tests/python_smoke.py`) over the full §10.1 surface.

## Documented deviations and notes

1. **AES-256-GCM-SIV**: the frozen contract defines exactly one suite (`0x01`,
   ChaCha20-Poly1305) with no negotiation, so AES-GCM-SIV is not a wire option in v1.
   It is retained as a local optional primitive (`zeon_core::siv`,
   RFC 8452 encrypt/decrypt helpers with unit tests) from the original Section 1
   brief, clearly outside the ZEONP wire protocol.
2. **Attestation hash field**: §6.3 places `attestation_evidence_sha512` inside the
   signed HELLO_SERVER while the evidence (bound to `h_final`) travels afterwards.
   This implementation resolves the ordering by accepting evidence supplied to the
   responder session before HELLO processing via `set_attestation_evidence` (field =
   its SHA-512, chunks auto-queued after FINISHED_SERVER), or, when evidence is
   supplied later by glue-sealed chunks, a zero field with `attest_ok` enforcing
   `claimed == SHA512(received evidence)`. Either way the evidence bytes are bound
   by hash and the provider callback checks the §7.2 nonce binding before
   `attest_ok` releases FINISHED_CLIENT. Flagged for a contract erratum (§1.3).
3. **ML-DSA signing**: uses the FIPS 204 deterministic signing variant with empty
   context (`sign_deterministic(msg, b"")` in the `ml-dsa` crate); signatures verify
   under the standard randomized-variant verification path.
4. **Epoch synchronization**: `ck` is a single chain per session (contract §6.5), so
   a locally triggered epoch advance also switches receive keys; frames still in
   flight under the old epoch are stale and rejected with `SEQ_MISMATCH`, matching
   the receiver rules in §4.5.
