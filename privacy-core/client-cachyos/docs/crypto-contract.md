# Crypto-core contract consumed by the CachyOS client

Frozen contract: `contracts/interface.md` §10 (module `zeon_core`, classes
`Client`/`Session`, functions `ztensor_build`/`ztensor_parse`,
`argon2id_derive`, `vault_create`) and §5 (ZTENSOR1), §4 (ZEONP frames),
§6 (handshake), §7 (attestation/vault/HPKE), §8 (messages, JOB_MANIFEST),
§10.3 (error codes), §11 (privacy labelling).

The Section 1 build present in `../crypto-core/` currently exports the module
`zeon_crypto` with `Vault`, `Initiator`, `Responder`, `Session`
(`seal`/`open`), and `bucket_len`. That surface differs from §10's
`Client`-based API, so this client's loader supports **both** surfaces
strictly and refuses anything else:

## Discovery and validation

`load_crypto_backend()` searches `ZEON_CRYPTO_CORE_PATH` / `--crypto-core`
(authoritative when set), then `../crypto-core/`, `./crypto-core/`,
`/crypto-core/`, including `.venv/lib/python*/site-packages` layouts, then
Python imports `zeon_core` and `zeon_crypto`.

- `zeon_crypto` surface: requires `Vault`, `Initiator`, `Responder`,
  `Session`, `bucket_len`. Validation runs `bucket_len(0) == 256`,
  `bucket_len(237) == 512`, then a full in-process handshake between two
  temporary vaults: seal/open round-trip must succeed and replay must fail.
- `zeon_core` surface: requires `Client`, `Session`, `ZeonError`,
  `argon2id_derive`, `vault_create`, `ztensor_build`, `ztensor_parse`.
  Validation runs a `ztensor_build`/`ztensor_parse` round-trip.
- A present-but-nonconformant module is a hard `CryptoContractError`.
- There is no development fallback: a missing `zeon_core` module fails
  closed with `CryptoCoreUnavailable`. `zeon-client check` reports
  `crypto_kind` so the active surface is always visible.

## Channel mapping

Both real surfaces are adapted to one internal `SecureChannel`
(`request_payload(msg_type, payload, expected_type)`):

- `zeon_crypto`: `Initiator.start/accept/finish` handshake messages are
  exchanged over the raw transport, then `Session.seal/open` carry ZEONP
  frames. Attestation gating (Mode C) happens client-side before the
  handshake starts, because this surface has no attestation hooks.
- `zeon_core`: `Client.client_session(job_context)` drives
  `next_outgoing`/`inbound`; if `pending_attestation()` returns evidence,
  the client's `attestation_gate` must approve it, after which
  `attest_ok(sha512(evidence))` releases `FINISHED_CLIENT`
  (contract §6.3/§7.2). Rejection calls `attest_reject()` and aborts.
The real surfaces bind frames through the ZEONP header AAD and dual
transcript per §4.4/§6.3.

## ZTENSOR1 (contract §5)

96-byte header: magic `ZTEN`, version 1, dtype enum
(F16=1, BF16=2, F32=3, I64=4, I32=5, U8=6), rank 1..4, flags
(CONTINUOUS=1, SHARE=2, NO_CONVERT=4), shape[8] u32 LE (zero past rank),
num_elements u64, data_len u64, SHA-256 of data, CRC-32C over bytes 0..87,
reserved zero. Total size is exactly `96 + data_len`. Receivers validate
CRC, shape, lengths, dtype-for-role, and data hash before use; no implicit
dtype conversion. bf16 payloads are little-endian uint16 bit patterns.

Streams outside a ZEONP session carry an additional u64 length prefix.
No object-serialization format is used anywhere (`src/` is AST-scanned in
tests for the banned loaders).

## Mode B field arithmetic (contract §5 dtype I64, proofs §7)

Shares are uint64 representatives modulo `p = 2^64 - 59`:
`[x]_0 = r`, `[x]_1 = x - r (mod p)`, `r` uniform per element from
`secrets`. Floats enter the field as fixed point `round(x * 2^16) mod p`
(centred decoding on reconstruction). Linear share transforms reconstruct
exactly over the field; either share alone is uniform and independent of `x`.

## JOB_MANIFEST (contract §8.2)

`zeonp.build_job_manifest` emits the exact JSON hashed into the transcript:
`ZEONP1/1`, job id, mode, suite 1, image dimensions (multiples of 32,
256..2048), steps with `t` as descending f64 bit patterns
(`3ff0000000000000` down to `0000000000000000`), Euler sampler, providers,
tensor roles with SHA-256 of tensor data, seed commitment
`SHA256(seed ‖ job_id)` (seed never sent), and tensor byte caps.
Mode B additionally requires a second worker id and passes
`assert_providers_independent` (distinct `operator_id`, distinct
non-null `parent_id`).
