# ZEONP v1: Shared Interface Contract (Triple-Hybrid Amendment)

Status: **AMENDED**. The Triple-Hybrid PQ + Dual-AEAD amendment below
supersedes the original single-KEM/single-AEAD layouts in §§4, 6 and 7.4
for all builds after 2026-12-14. Wire magic, header size, and JSON
manifest shape are unchanged; handshake sizes, transcript derivation,
key schedule, vault file version 2, and error codes 0x101A–0x101D are
new. Any change to a constant, layout, enum, or signature here requires
incrementing the protocol version (§1.3); silent divergence is a
conformance failure.
Sources for every cryptographic fact: `research/rag-index.md` (`[R§n]`).
Design rationale/proofs: `research/architecture-proofs.md` (`[P§n]`).

## 1. Conformance

### 1.1 Keywords

MUST / MUST NOT / SHOULD / MAY are RFC 2119/8174 keywords: the exact
conventions of RFC 9180 §2 `[R§1.3]`.

### 1.2 Suite summary (the only v1 suite)

| Primitive | Choice | Source |
|---|---|---|
| PQ KEMs | ML-KEM-1024 (FIPS 203) **and** FrodoKEM-1344-SHAKE (`oqs` crate, vendored liboqs; `classic_mceliece` NOT enabled) | `[R§1.1]` |
| Classical DH | X25519 (RFC 7748 via `[R§1.3]`/`[R§1.8]`) | 32 B keys |
| Signatures | ML-DSA-87 (FIPS 204, empty context) **and** SLH-DSA-SHAKE-256s (FIPS 205 hash-based root identity), both verified on every transcript | `[R§1.2]` |
| KDF | HKDF-SHA-512 (RFC 5869 over SHA-512 `[R§1.6]`) | HashLen 64 |
| AEAD cascade | XChaCha20-Poly1305 (inner, 32 B key, 24 B nonce, 16 B tag) → AES-256-GCM-SIV (outer, 32 B key, 12 B nonce, 16 B tag) | `[R§1.4]` |
| Transcript hash | Dual SHA-512 + BLAKE3 over length-prefixed transcript fields | `[R§1.6]` |
| Handshake DoS gate | Stateless keyed-BLAKE3 cookie challenge (§6.3) before any FrodoKEM/SLH-DSA work | §6.3 |
| Tensor digest | SHA-256 | `[R§1.6]` |
| Local vault KDF | Argon2id v0x13 (RFC 9106) | `[R§1.5]`, §7.4 |
| HPKE (Mode C key release only) | DHKEM(X25519,HKDF-SHA256)=`0x0020` / HKDF-SHA512=`0x0003` / ChaCha20Poly1305=`0x0003` | `[R§1.3]` (AEAD id `0x0003`, Table 5: verified) |

Suite byte `0x01` on the wire denotes exactly this table. There is no
negotiation in v1: a peer offering anything else is rejected
(`MODE_NOT_ALLOWED` / handshake abort). Downgrade attacks are therefore
impossible by construction; adding a suite later is a version bump.

### 1.3 Versioning / errata

`proto_ver = 1`. Errata to this contract: append a dated errata section
at the end of this file; never edit a frozen table in place. Constants
in `schema.json` `constants` (§9) MUST equal the tables here: the
Section 0 verification script checks this mechanically.

## 2. Notation

All multi-byte integers are **little-endian** unless labelled BE.
`LP(x)` = `u64 BE(len(x)) ‖ x` (transcript hashing only).
`SHA512(x)`, `SHA256(x)`, `HMAC-SHA512`, `HKDF-Extract/Expand` per
`[R§1.6]`. Hex on the wire (JSON fields) is lowercase, no `0x`.
`‖` concatenation. `u8/u32/u64` fixed widths. ASCII labels are exact
byte strings, quoted.

## 3. Roles, transports, channels

- A **channel** is one ordered, reliable byte stream (TCP connection,
  QUIC stream, or Unix socket) carrying ZEONP frames (§4) back-to-back
  with no inter-frame bytes. UDP/out-of-order transport is **not** v1
  (sequence enforcement in §4.5 assumes order).
- Channels: **C↔W** client↔worker (dir 0/1); **S0↔S1** Mode-B
  server↔server (dir 2/3), established with the §6 handshake using
  S0/S1 pinned configs. One handshake per (channel, job).
- A **job** is one image generation/edit with one `job_id` (16 random
  bytes from the client CSPRNG, non-zero). The cleartext `job_id` never
  appears on the wire: header bytes 12..28 carry a rotated opaque
  per-epoch handle (§4.2).

## 4. Wire frame format

### 4.1 Constants

```
FRAME_MAGIC        = 5A 45 4F 4E            ("ZEON")
HEADER_LEN         = 64
TAG_LEN            = 16                     (per AEAD layer, [R§1.4])
DUAL_TAG_LEN       = 32                     (inner XChaCha tag + outer AES-GCM-SIV tag)
MAX_FRAME_LEN      = 1_048_672              (= 64 + 1_048_576 + 32)
MAX_PLAIN_BUCKET   = 1_048_576              (2^20, padded plaintext incl. len prefix)
MIN_PLAIN_BUCKET   = 256                    (2^8)
LEN_PREFIX_LEN     = 4                      (u32 LE real payload length inside plaintext)
MAX_REAL_PER_FRAME = 1_048_572              (= MAX_PLAIN_BUCKET − 4)
FRAG_HEADER_LEN    = 24                     (§4.8)
MAX_HS_PAYLOAD     = 1_048_608              (= MAX_FRAME_LEN − 64, handshake-plain only)
REKEY_FRAME_LIMIT  = 1_000_000              (frames per epoch per direction, §6.5)
MAX_TENSOR_BYTES_CLIENT = 67_108_864        (64 MiB reassembly cap at client)
MAX_TENSOR_BYTES_WORKER = 1_073_741_824     (1 GiB reassembly cap at worker/server)
MAX_TENSOR_BYTES_DEFAULT_JOB = 1_073_741_824 (manifest may only lower caps)
```

Deviation from Noise's 65535 B message cap `[R§1.7]` is deliberate
(tensors > 64 KiB); see rag-index §1.7.

### 4.2 Header layout (64 B, fixed)

| Off | Len | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic | `5A 45 4F 4E` |
| 4 | 1 | proto_ver | `0x01` |
| 5 | 1 | msg_type | §8.1 table |
| 6 | 1 | flags | bit0 PADDED, bit1 CHAFF, bit2 FRAGMENTED, bit3 HANDSHAKE_PLAIN, bits4–7 MUST be 0 |
| 7 | 1 | mode | `0`=A, `1`=B, `2`=C, `0xFF`=none (handshake-plain frames before mode lock MAY use `0xFF` only until HELLO exchange completes; after that MUST equal job mode) |
| 8 | 4 | total_len u32 LE | whole frame incl. header and both tags; `≤ MAX_FRAME_LEN`; for AEAD frames `= 64 + bucket + 32`; for HANDSHAKE_PLAIN `= 64 + payload_len` |
| 12 | 16 | wire_handle | opaque per-epoch handle: handshake frames use `HMAC-SHA512(prologue_hash, "ZEONP1 handle-hs")[0..16]`; AEAD frames use `HMAC-SHA512(h_final, "ZEONP1 handle" \| epoch_u32BE)[0..16]`. The cleartext job_id is never transmitted; receivers MUST compare in constant time (`TRANSCRIPT_MISMATCH` on mismatch) |
| 28 | 16 | frame_id | CSPRNG random per frame (chaff included); MUST NOT repeat within a job on the same channel |
| 44 | 8 | send_seq u64 LE | per-direction monotonic counter (§4.5) |
| 52 | 4 | epoch u32 LE | key epoch, starts 0 (§6.5) |
| 56 | 1 | dir | 0 C→W, 1 W→C, 2 S0→S1, 3 S1→S0; MUST equal nonce byte 0 (§4.4) |
| 57 | 3 | reserved | MUST be zero; counted in header CRC |
| 60 | 4 | header_crc32c u32 LE | CRC-32C (Castagnoli, reflected poly `0x82F63B78`, init/xorout `0xFFFFFFFF`) over header bytes 0..59 |

`header_crc32c` is a cheap pre-auth sanity check only (garbage rejection
before allocation); integrity/authenticity come from the AEAD tag over
the header as AAD (§4.4) or, for HANDSHAKE_PLAIN, from ML-DSA signatures
+ transcript binding (§6). It is never a security boundary.

**Worked example (known-answer, §12 test 1).** Header for
`msg_type=0x12 TENSOR_CONDITION, flags=PADDED, mode=A, total_len=336,
job_id=00..0f, frame_id=10..1f, seq=1, epoch=0, dir=0`:

```
5a454f4e 01 12 01 00 50010000
000102030405060708090a0b0c0d0e0f
101112131415161718191a1b1c1d1e1f
0100000000000000 00000000 00 000000 2251e5e7
```

(`header_crc32c = 0xe7e55122`, stored LE `22 51 e5 e7`.) Its AEAD nonce
per §4.4 is `000000000000000000000001` (dir‖epoch24BE‖seq64BE).

### 4.3 Payload construction (AEAD frames)

Sender: `plain = u32LE(len(real)) ‖ real ‖ random_pad`, where
`len(plain_without_pad) = 4 + len(real)` and the pad (CSPRNG bytes)
extends `plain` to exactly the next power-of-two bucket
`bucket ∈ {256, 512, 1024, …, 1_048_576}` with `bucket ≥ 4+len(real)`;
if `4+len(real)` exceeds `MAX_PLAIN_BUCKET` the sender MUST fragment
(§4.8): a single AEAD frame never carries more. FLAGS.PADDED MUST be
set on every AEAD frame (pad length may be zero when `4+len(real)` is
already a bucket). Receiver: after successful AEAD open, read
`real_len`, require `4 ≤ …` and `real_len ≤ bucket−4`
(`BAD_PADDING_LEN` otherwise), slice `real`, discard pad bytes without
inspection. `bucket` is derived from `total_len`: `bucket = total_len −
64 − 32` and MUST be a power of two in [256, 1_048_576] (`BAD_PADDING_LEN`
if not). Residual leak: frame size reveals the bucket only.

HANDSHAKE_PLAIN frames (types `0x00`/`0x01` only, FLAGS.HANDSHAKE_PLAIN
set, PADDED/FRAGMENTED clear): payload follows the header unencrypted,
no length prefix, no tag. Contents are public values only (§6).

### 4.4 Dual-AEAD cascade invocation

Every AEAD frame passes through two independent 256-bit directional keys
(`k_inner`, `k_outer`, §6.3) in cascade:

```
inner_ct = XChaCha20-Poly1305-Encrypt(k_inner, nonce24, aad = header64 ‖ h_final, plain)
ct       = AES-256-GCM-SIV-Encrypt(k_outer, nonce12, aad = header64 ‖ h_final, inner_ct)
wire     = header64 ‖ ct   (ct includes both 16 B tags)
```

Nonces are strict monotonic counters, never repeated under a key:

```
nonce12 = dir_u8 ‖ epoch_u24BE ‖ send_seq_u64BE
nonce24 = dir_u8 ‖ epoch_u24BE ‖ send_seq_u64BE ‖ 0x00*12
```

Uniqueness: `(key,dir,epoch,seq)` never repeats: keys are directional
and per-epoch; `seq` is strictly +1 per `(direction, epoch)`; epoch
increments only via ratchet (§6.5) which rekeys. AAD binds the entire
64 B header exactly as transmitted (including `total_len`, wire handle,
`epoch`, `dir`, CRC) plus the 64 B final transcript hash `h_final`.

### 4.5 Sequence/epoch receiver rules

Per `(channel, incoming dir)`: expected `seq` starts at 0 (the
HANDSHAKE_PLAIN HELLO consumes seq 0). Each subsequent frame MUST have
`seq = prev+1` within the same epoch (`SEQ_MISMATCH` otherwise:
replay and reordering are both fatal). `epoch` MUST equal current or
current+1 (ratchet, `EPOCH_SKIP` if greater; stale epoch `SEQ_MISMATCH`).
Chaff frames consume sequence numbers like any frame (§4.7): there is
no out-of-band nonce space.

### 4.6 Receiver algorithm (implement exactly; OOM-DoS posture)

1. Stream-read 64 header bytes. Validate magic, ver, CRC, reserved
   zero, `total_len ∈ [64, MAX_FRAME_LEN]`, and for AEAD types
   `total_len−80 ∈ buckets`: **before allocating the body**. A frame
   claiming more than `MAX_FRAME_LEN` is rejected on the header alone.
2. Read `total_len−64` bytes (bounded by the cap: a single frame can
   force at most ~1 MiB allocation).
3. HANDSHAKE_PLAIN: deliver payload to handshake state machine.
   AEAD: open with derived key/nonce/AAD; auth failure =
   `AEAD_AUTH_FAIL`, discard, and the connection MUST be closed
   (do not attempt resync: nonce state is unrecoverable by design).
4. Unpad (§4.3), dispatch by `msg_type` + direction table (§8.1).

### 4.7 Chaff

Type `0xFF`, FLAGS.PADDED|CHAFF, `real` = CSPRNG bytes of sender-chosen
length ≤ `MAX_REAL_PER_FRAME`. Receivers MUST decrypt, verify seq/AEAD
normally, then discard without side effects (chaff `frame_id`s are not
recorded). Senders SHOULD emit chaff at fixed jittered intervals to
mask job timing; chaff is optional in v1: a peer MUST NOT require it.
Chaff never carries FRAGMENTED/CHAIN semantics.

### 4.8 Fragmentation

For payload types marked FRAG in §8.1 whose `real` exceeds
`MAX_REAL_PER_FRAME − FRAG_HEADER_LEN`: `real = FRAG ‖ chunk_i`, FLAGS
.FRAGMENTED set, FRAG (24 B) =
`frag_index u32LE ‖ frag_count u32LE ‖ total_len u64LE ‖ offset u64LE`.
Rules: indices `0..count−1` in order on the ordered channel; all chunks
except the last are exactly `MAX_REAL_PER_FRAME − 24` bytes of chunk
data; `offset = index · (MAX_REAL_PER_FRAME − 24)` for non-last;
`total_len` is the unfragmented payload length (≤ role cap §4.1,
checked at frame 0 before buffering further: `TENSOR_TOO_LARGE`).
One fragmented transfer at a time per direction (application frames of
other types interleave only as STEP_COMMIT/ERROR/CHAFF). Reassembly
buffer cap = role cap; exceeding either cap aborts the job.

## 5. ZTENSOR1: raw binary tensor format

Used inside TENSOR_*/SHARE_*/RESULT_* payloads and across the FFI
(§10). `pickle` and `torch.load` are **banned** anywhere in the
codebase (Section 3 CI grep gate); weights enter only as safetensors /
GGUF through the model loaders `[R§3.3]`, never across a ZEONP boundary
in serialized-object form.

### 5.1 Header (96 B, fixed)

| Off | Len | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic | `5A 54 45 4E` ("ZTEN") |
| 4 | 1 | version | `0x01` |
| 5 | 1 | dtype | §5.2 |
| 6 | 1 | rank | 1..4 (wire tensors); FFI scalars use rank 1 |
| 7 | 1 | flags | bit0 CONTINUOUS(row-major, MUST be 1), bit1 SHARE (§7.1/§8), bit2 NO_CONVERT (receiver must not silently cast dtype), others 0 |
| 8 | 32 | shape[8] u32 LE | dims 0..rank−1 >0; dims rank..7 MUST be 0 |
| 40 | 8 | num_elements u64 LE | = product(shape[0..rank]) (checked, overflow ⇒ reject) |
| 48 | 8 | data_len u64 LE | = num_elements × elem_size(dtype) (checked) |
| 56 | 32 | data_sha256 | SHA-256 over the data bytes only |
| 88 | 4 | header_crc32c | as §4.2, over bytes 0..87 |
| 92 | 4 | reserved | 0 |

Total ZTENSOR1 size = 96 + data_len, exactly; trailing bytes are
`TENSOR_HEADER_INVALID`. Transmitted byte order is little-endian
element order (f16/bf16 bit patterns stored LE).

### 5.2 dtype enum

| id | dtype | elem bytes | wire use |
|---|---|---|---|
| 0 |: (invalid) |: | reject |
| 1 | F16 (IEEE half) | 2 | allowed |
| 2 | BF16 | 2 | allowed (model native `[R§3.2]`) |
| 3 | F32 | 4 | allowed |
| 4 | I64 (uint64 field representative `< p`, §7.1 of proofs) | 8 | Mode B shares only; reject if ≥ p |
| 5 | I32 | 4 | allowed (counts/indices tensors only) |
| 6 | U8 | 1 | allowed |
| 7 | BOOL | 1 | FFI/local only; reject on wire |

No implicit conversion: a receiver expecting dtype X and receiving Y
MUST reject (`TENSOR_HEADER_INVALID`) unless the manifest role declares
that conversion and NO_CONVERT is clear. f16↔bf16 conversion rules are
the model adapter's documented responsibility (Section 2), never the
frame layer's.

### 5.3 Validation (receiver, in order)

magic/version/CRC → rank/shape sanity → checked `num_elements`/`data_len`
against both header and actual payload length → dtype allowed for the
role/dir → SHA-256(data) match → manifest role expectations
(shape/dtype/`data_sha256`) → provider call. Any failure aborts the job
with the §10 code. (SHA-256 here detects corruption/bugs under AEAD;
the manifest hash additionally binds integrity to the signed manifest.)

## 6. PQ hybrid handshake (per channel, per job)

### 6.1 Pinned configuration (pre-shared, never negotiated)

Client config (schema `PeerConfig`, §9) pins per peer: `peer_id` (UTF-8),
`x25519_static_pk` (32 B), `mldsa87_pk` (2592 B `[R§1.2]` caveat applies:
Section 1 re-verifies lengths vs FIPS 204/library), `slh_dsa_pk` (64 B,
SLH-DSA-SHAKE-256s root identity),
`provider_manifest_sha512` (64 B), `tee_policy_sha512` (64 B or null:
required for Mode C), `allowed_modes ⊆ {A,B,C}`. The client's own
identity mirrors this (static X25519 seed 32 B + ML-DSA-87 seed 32 B +
SLH-DSA-SHAKE-256s secret 128 B, vault-wrapped §7.4; public halves
pinned in its config / given to workers out-of-band). Job contexts MAY
carry `provider_a`/`provider_b` Mode-B manifests; when both are present
the Rust `Session` constructor runs `check_provider_independence`
before any handshake bytes are produced. **No TOFU in v1.**

### 6.2 Prologue and transcript

```
P0 = LP("ZEONP1") ‖ 0x01 ‖ mode_u8 ‖ LP(job_id16)
     ‖ LP(manifest_sha512_64) ‖ LP(provider_manifest_sha512_64)
     ‖ LP(tee_policy_sha512_64 ‖ 0x00*64 if null)
     ‖ LP(client_id_utf8) ‖ LP(worker_id_utf8)
     ‖ LP(client_x25519_pk) ‖ LP(worker_x25519_pk)
     ‖ LP(client_mldsa87_pk) ‖ LP(worker_mldsa87_pk)
     ‖ LP(client_slh_dsa_pk) ‖ LP(worker_slh_dsa_pk)
prologue_hash = SHA512(P0)
```

`manifest_sha512` = SHA-512 over the exact JOB_MANIFEST bytes (§8.2):
hashing wire bytes avoids canonical-JSON disputes. The transcript hash
is dual: for fields `f1..fn`, let `buf = LP(f1) ‖ … ‖ LP(fn)`; then
`dual(buf) = SHA512(SHA512(buf) ‖ BLAKE3(buf))` (64 B). `h_pre` is the
dual hash over `(prologue_hash, hello_client_payload,
hello_server_payload_without_sigs)` and therefore binds every ephemeral
and static public key, both KEM ciphertexts, and both nonces.
`h_final` additionally binds both server signatures (§6.3).

### 6.3 Messages (exact payload layouts)

COOKIE_REQUEST (type `0x04`, C→W, HANDSHAKE_PLAIN, seq 0), 32 B, and
COOKIE_REPLY (type `0x05`, W→C, HANDSHAKE_PLAIN, seq 0), 72 B, form the
stateless DoS gate. The client sends a fresh 32 B nonce. The worker
replies `nonce ‖ bucket_u64BE ‖ tag[32]` where
`bucket = unix_seconds / 60` and
`tag = BLAKE3-keyed(derive_key("ZEONP1 cookie key v1",
x_seed ‖ mldsa_seed ‖ slh_sk), nonce ‖ bucket ‖ job_id)`.
No state is kept. The worker MUST NOT run ML-KEM/FrodoKEM
encapsulation or any signing until a later HELLO_CLIENT presents a tag
that recomputes exactly (constant-time) for the current or previous
bucket, else `COOKIE_INVALID` (0x101B). The cookie nonce is reused as
the HELLO_CLIENT nonce so the issued tag verifies statelessly.

HELLO_CLIENT (type `0x00`, C→W, HANDSHAKE_PLAIN, seq 1), 23320 B:

```
client_eph_x25519[32] ‖ client_eph_mlkem1024_pk[1568]
‖ client_eph_frodokem1344shake_pk[21520] ‖ client_nonce(=cookie nonce)[32]
‖ cookie_bucket_u64BE[8] ‖ cookie_tag[32]
‖ client_static_x25519_pk[32] ‖ worker_static_expected[32] ‖ prologue_hash[64]
```

Worker MUST abort (`PIN_MISMATCH`) if `worker_static_expected` ≠ its
pinned static pk, if `prologue_hash` mismatches its own computation, or
(`COOKIE_INVALID`, checked before expensive operations) if the cookie
does not verify. The worker learns `manifest_sha512` only via the
prologue; JOB_MANIFEST arrives later and its hash MUST equal this
(checked at §8.2, abort otherwise).

HELLO_SERVER (type `0x01`, W→C, HANDSHAKE_PLAIN, seq 1), 57879 B:

```
server_eph_x25519[32] ‖ mlkem1024_ct[1568] ‖ frodokem1344shake_ct[21632]
‖ server_nonce[32] ‖ server_static_x25519_pk[32]
‖ provider_manifest_sha512[64] ‖ attestation_evidence_sha512[64]
‖ format_u8 ‖ reserved[3]=0 ‖ tee_hpke_x25519_pk[32]
‖ mldsa87_sig[4627] ‖ slh_dsa_shake256s_sig[29792]
```

`tee_hpke_x25519_pk` is a fresh per-job HPKE recipient key generated by
the worker (Mode C; all-zero in Modes A/B, enforced both sides).
`attestation_evidence_sha512` is SHA-512 over the concatenated
attestation evidence bytes (Mode C; `0x00*64` in Modes A/B: Mode C
evidence itself travels in ATTESTATION_CHUNK frames §8.1 *after* keys
exist but *before* FINISHED_CLIENT is released, §7.2); `format`: 0 none,
1 NVIDIA+TDX, 2 NVIDIA+SNP (others invalid in v1; Mode C with a zero
attestation hash is `PIN_MISMATCH`).
Signatures over `h_pre` (§6.2): ML-DSA-87 (empty ctx) over
`LP("ZEONP1 server-hello") ‖ h_pre`, and SLH-DSA-SHAKE-256s over
`LP("ZEONP1 server-hello-slh") ‖ h_pre`. The client verifies **both**
with the pinned worker `mldsa87_pk` / `slh_dsa_pk` (constant-time
length/pin checks; `MLDSA_VERIFY_FAIL` / `SLH_VERIFY_FAIL` 0x101C) and
checks every pinned field (`PIN_MISMATCH`). Stripping either signature
or either KEM ciphertext changes the payload length or a signature and
aborts the handshake: there is no negotiation field to downgrade.

Shared secrets (each 32 B; order fixed):

```
ss_kem   = ML-KEM-1024.Decaps(sk_client_eph, mlkem_ct)          (client)
         = ML-KEM-1024.Encaps(client_eph_mlkem_pk).ss           (server)
ss_frodo = FrodoKEM-1344-SHAKE.Decaps(sk_client_eph, frodo_ct)  (client)
         = FrodoKEM-1344-SHAKE.Encaps(client_eph_frodo_pk).ss   (server)
ss_ee    = X25519(ephC, ephS)     ss_se = X25519(staticC, ephS)
ss_es    = X25519(ephC, staticS)  ss_ss = X25519(staticC, staticS)
IKM      = ss_kem ‖ ss_frodo ‖ ss_ee ‖ ss_se ‖ ss_es ‖ ss_ss    (192 B)
PRK      = HKDF-Extract(salt = 0x00*64, IKM)                    (HKDF-SHA-512)
h_final  = dual(LP(h_pre) ‖ LP(mldsa87_sig) ‖ LP(slh_dsa_sig))
ck_0     = HKDF-Expand(PRK, "ZEONP1 ck0" ‖ h_final, 64)
k_inner(dir,epoch) = HKDF-Expand(ck_epoch, "ZEONP1 dir-inner" ‖ dir_u8
                                 ‖ epoch_u32BE ‖ h_final, 32)
k_outer(dir,epoch) = HKDF-Expand(ck_epoch, "ZEONP1 dir-outer" ‖ dir_u8
                                 ‖ epoch_u32BE ‖ h_final, 32)
```

Any X25519 output of all-zero bytes MUST abort (`X25519_BAD_POINT`).
Lengths of KEM keys/ciphertexts/signatures are exact (§6.3); any
deviation aborts.

FINISHED_CLIENT (type `0x02`, first AEAD frame C→W) and
FINISHED_SERVER (type `0x03`, first AEAD frame W→C): payload is JSON
(schema `FinishedPayload`):
`{"v":1,"role":"client"|"worker"|"server0"|"server1","transcript_sha512":"<128 hex>","sig":"<9254 hex>","sig_slh":"<59584 hex>"}`
where `sig` = ML-DSA-87 (empty ctx) over
`LP("ZEONP1 finished-client") ‖ h_final` (resp. `"finished-worker"`),
and `sig_slh` = SLH-DSA-SHAKE-256s over
`LP("ZEONP1 finished-client-slh") ‖ h_final` (resp. worker label).
Receiving the AEAD-valid FINISHED proves possession of the derived
keys; both signatures additionally authenticate the static root
identities. Neither side sends JOB_MANIFEST / accepts application
frames before the peer's FINISHED verifies. In Mode C the client MUST
NOT emit FINISHED_CLIENT until §7 checks pass (attest_ok / provider
`verify_attestation`), and emits KEY_RELEASE (§7.5) immediately after
its FINISHED frame; workers MUST NOT accept application data before
FINISHED_CLIENT.

### 6.4 State machine

States: `INIT → COOKIE_SENT → HELLO_SENT` (client) / `INIT` (server,
cookie issuance is stateless) `→ KEYS_DERIVED →` (Mode C client:
`→ ATTEST_WAIT → KEYS_DERIVED`) `→ ESTABLISHED → CLOSED`. Any out-of-order message,
wrong dir, seq/epoch violation, or verification failure transitions to
`CLOSED` with the §10 error and wipes all secrets (ephemeral X25519/
ML-KEM private keys, PRK, ck, dir keys MUST be zeroized on close:
`[R§1.8]` Rosenpass zeroization practice is the reference behaviour).

### 6.5 Ratcheting (per-job + within-job epochs)

Fresh ephemerals per job give per-job forward secrecy (assuming
zeroization). Within a job, the sender increments `epoch` before the
frame that would exceed `REKEY_FRAME_LIMIT` sends in the current
epoch (or at job phase boundaries if the implementation chooses
earlier: receivers accept `epoch+1` at any frame boundary):
`ck_{e+1} = HKDF-Expand(ck_e, "ZEONP1 ratchet" ‖ (e+1)_u32BE ‖
h_final, 64)`; direction keys (inner and outer) via §6.3 formulas with the new `ck`; the wire handle rotates with the epoch (§4.2).
Old `ck_e` MUST be wiped after deriving `ck_{e+1}` (keep only current).

### 6.6 Server↔server channel (Mode B)

Identical handshake with roles S0→S1 (dir 2/3), peer configs pinned
mutually, `mode = B`, manifest = the same JOB_MANIFEST hash (S1 learns
mode/prologue identically). The S0–S1 channel carries only §8.1
MPC/SHARE types. Independence check (§4.4 of proofs): client MUST
refuse to start Mode B if S0/S1 provider manifests share
`operator_id` or `parent_id` (`PROVIDER_NOT_INDEPENDENT`).

### 6.7 Transport-security note (WireGuard/Rosenpass `[R§1.8]`)

ZEONP is self-sufficient (hybrid PQ handshake + AEAD). Deployments MAY
additionally tunnel C↔W inside WireGuard+Rosenpass as defense in
depth; ZEONP security claims never depend on it, and Mode B/C trust
decisions are made from ZEONP/attestation evidence, not tunnel state.

## 7. Mode C attestation, vault, HPKE key release

### 7.1 Evidence formats (policy-pinned)

`format=1`: NVIDIA GPU evidence + Intel TDX quote. `format=2`: NVIDIA +
AMD SEV-SNP report. Evidence bytes = concatenation of the vendor blobs
in the order: GPU report/EAT, CPU quote/report, collateral/supplement:
Section 3 defines the exact sub-framing inside the blob (length-prefixed
fields) and pins NRAS/C++-SDK versions `[R§4.1]`; ZEONP core only
transports and hashes it. A hypervisor vTPM quote alone is **not**
acceptable evidence (hardware-rooted evidence only `[R§4.3]`).

### 7.2 Nonce binding

`attest_nonce[32] = SHA512("ZEONP1 attest" ‖ h_final ‖ job_id)[0..32]`,
presented to vendors per their nonce/report_data APIs (TDX/SNP
`report_data` is 64 B: implementations place
`SHA512("ZEONP1 reportdata" ‖ attest_nonce ‖ ephemeral_binding_digest)`
there, where `ephemeral_binding_digest = SHA512(tee_eph_x25519_pk ‖
tee_ml_dsa_pk ‖ hpke_pk)`: exact 64 B construction; Section 3 must not
truncate key material into report_data directly). Client recomputes
and compares all bindings before KEY_RELEASE.

### 7.3 Verification checklist (client, all MUST pass: proofs §8.2)

CPU quote signature chain + TCB ≥ policy floor + measurements == policy
(TDX MRTD/RTMR or SNP MEASUREMENT, SVN ≥ floor, policy forbids debug);
GPU device cert chains to pinned NVIDIA root, revocation fresh, mode
claim == CC-On (CC-DevTools ⇒ `ATTESTATION_REJECT` `[R§4.1]`), firmware/
driver/RIM measurements == policy, nonce claim == §7.2; collateral
`nextUpdate`/fetch age ≤ policy bound (default ≤30 d `[R§4.2]`).
NRAS-remote or local-verifier both acceptable *iff* the verifier's
trust root and collateral age are pinned in `tee_policy`; the endpoint
URL/version is deployment config (Section 3), never hardcoded trust.

### 7.4 Argon2id local vault (client only; never on the wire)

Vault file v2 = 120 B total (v1 96 B files remain readable):

| Off | Len | Field |
|---|---|---|
| 0 | 4 | magic `5A 56 4C 54` ("ZVLT") |
| 4 | 1 | version `0x02` (v1: `0x01`, 96 B, header 48 B) |
| 5 | 1 | profile (0=A, 1=B) |
| 6 | 1 | argon2 version `0x13` |
| 7 | 1 | tag_len `32` |
| 8 | 4 | m_kib u32 LE |
| 12 | 4 | t u32 LE |
| 16 | 4 | p u32 LE |
| 20 | 16 | salt (CSPRNG, per vault) |
| 36 | 12 | wrap_nonce (CSPRNG) |
| 48 | 1 | flags (bit0 = 256-bit offline keyfile mixed as Argon2id secret) |
| 49 | 7 | reserved zero |
| 56 | 16 | keyfile_id = BLAKE3(keyfile)[0..16] (zero when no keyfile) |
| 72 | 48 | wrapped master key = ChaCha20Poly1305(key=argon_out32, nonce=wrap_nonce, aad=header[0..72], pt=master_key32) \| tag |

When a keyfile is present it MUST be exactly 32 bytes and is passed to
Argon2id as the optional secret input (`Argon2::new_with_secret`);
unlock requires the same keyfile and verifies `keyfile_id` in constant
time. Profiles (from `[R§1.5]` recommendations, client-scaled, declared):
**A** (≥8 GiB RAM): `m=1_048_576 KiB (1 GiB), t=1, p=4`.
**B** (4 GiB): `m=65_536 KiB (64 MiB), t=3, p=4` (RFC's second
recommendation verbatim). Acceptance rule for stored params:
`p=4 ∧ ((t=1 ∧ m≥2^20) ∨ (t=3 ∧ m≥2^16))` else `VAULT_UNWRAP_FAIL`/
`VAULT_PARAMS_INVALID`. New vault creation enforces a minimum
passphrase entropy floor (`WEAK_PASSPHRASE` 0x101A): length ≥ 12,
charset-estimated entropy ≥ 55 bits, no dictionary/common-password
match, no single repeated byte, no 8-byte ascending run. Test suites
pass `allow_weak=true` explicitly where a weak fixture password is
intentional; production creation never does. Password input = raw
UTF-8 bytes from the UI (no normalization in v1).
Subkeys: `entry_key = HKDF(Expand(PRK=master, "ZEONP1 vault entry" ‖
alg_id ‖ key_id, 32)`; wrapped identity secrets are JSON (schema
`IdentityKeyEntry`: alg, key_id, nonce_b64, ct_b64) encrypted under
entry_key with ChaCha20-Poly1305, AAD = `alg_id‖key_id`. Known algs:
`x25519-static-seed`, `mldsa87-seed`, `mlkem1024-ephemeral-seed`,
`slh-dsa-shake256s-secret` (128 B). Vault file permissions MUST be
`0600`; master/subkeys zeroized on lock/close; Argon2 memory MUST be
released before model loading begins (proofs §4.6).

### 7.5 HPKE key release (Mode C only)

After §7.3 passes, client generates per-job key `K_job` (32 B CSPRNG)
and sends it in KEY_RELEASE (§8.1) as HPKE single-shot **base mode**
(RFC 9180 §6.1 `[R§1.3]`, `hpke` crate) to the attested TEE ephemeral
recipient key carried in HELLO_SERVER (`tee_hpke_x25519_pk`, §6.3):
suite `(0x0020, 0x0003, 0x0003)` (§1.2), `info = SHA512("ZEONP1 hpke
info" ‖ h_final ‖ attest_nonce)`, aad = `job_id`. The TEE-side
ephemeral private key MUST be generated inside the TEE and its public
half bound per §7.2 and into `h_pre`. The worker opens the release with
that ephemeral secret and exposes the result only as the session job
key. `K_job` is never sent in clear and never reused across jobs.
(Plain ZEONP AEAD already protects C→TEE traffic; HPKE exists so the
*job key* is bound to the attested key, not merely to the channel:
defense against a host-terminated channel.)

## 8. Application messages

### 8.1 Message types (u8)

Direction: C→W / W→C / either-as-labelled. `FRAG` = fragmentation (§4.8)
allowed/required for oversize payloads.

| Type | Name | Dir | Frag | Payload |
|---|---|---|---|---|
| 0x00 | HELLO_CLIENT | C→W | no | §6.3 binary |
| 0x01 | HELLO_SERVER | W→C | no | §6.3 binary |
| 0x02 | FINISHED_CLIENT | C→W | no | JSON FinishedPayload |
| 0x03 | FINISHED_SERVER | W→C | no | JSON FinishedPayload |
| 0x04 | COOKIE_REQUEST | C→W | no | §6.3 binary (32 B nonce) |
| 0x05 | COOKIE_REPLY | W→C | no | §6.3 binary (nonce ‖ bucket ‖ tag) |
| 0x10 | JOB_MANIFEST | C→W | no | JSON JobManifest (exact bytes hashed §6.2) |
| 0x11 | MANIFEST_ACK | W→C | no | JSON {manifest_sha512, accepted:bool, error_code:u32} |
| 0x12 | TENSOR_CONDITION | C→W | yes | ZTENSOR1 (§5), dtype BF16/F16 per role |
| 0x13 | TENSOR_INPUT | C→W | yes | ZTENSOR1 extra input tensor per manifest role |
| 0x14 | TENSOR_NOISE | C→W (A/C) or C→S0,S1 shares (B) | yes | ZTENSOR1 latent-shaped |
| 0x20 | STEP_COMMIT | either | no | JSON {seg_index, t_end_bits(hex u64), latent_sha256(hex64 of full ZTENSOR), steps_done} |
| 0x21 | TENSOR_LATENT | either per manifest | yes | ZTENSOR1 latent at segment boundary |
| 0x30 | ATTESTATION_CHUNK | W→C | yes | raw evidence chunk bytes (Mode C, pre-FINISHED_CLIENT) |
| 0x31 | SHARE_OFFER | C→S0 and C→S1 | yes | JSON {share_index:0\|1, role, ztensor_sha256} followed by tensor in next TENSOR_* frame: implementations MUST send SHARE_OFFER then the share tensor frame with matching role |
| 0x40 | SHARE_TENSOR | S0↔S1 | yes | ZTENSOR1 dtype I64, SHARE flag |
| 0x41 | MPC_OPENING | S0↔S1 | yes | ZTENSOR1 (opened values per §7-of-proofs protocol) |
| 0x42 | MPC_STEP_DONE | S0↔S1 | no | JSON {step, t_bits, ok:bool} |
| 0x50 | RESULT_LATENT | W→C (A/C); Sᵢ→C shares (B) | yes | ZTENSOR1 final latent (Mode B: I64 shares) |
| 0x51 | RESULT_DONE | W→C | no | JSON {manifest_sha512, result_sha256, steps, t_final_bits, sig:ML-DSA-87 over LP("ZEONP1 result")‖manifest_sha512‖result_sha256_bytes} |
| 0x60 | KEY_RELEASE | C→W | no | JSON {hpke_enc_b64, hpke_ct_b64} (§7.5, Mode C) |
| 0x7E | ERROR | either | no | JSON {code:u32, msg:str ≤256 B UTF-8} |
| 0x7F | CLOSE | either | no | JSON {reason:str} |
| 0xFF | CHAFF | either | no | random (§4.7) |

Unknown type ⇒ `UNKNOWN_MSG_TYPE` + close. Wrong direction ⇒
`WRONG_DIRECTION` + close.

### 8.2 JOB_MANIFEST (JSON; schema `JobManifest` in schema.json)

Required: `protocol:"ZEONP1/1"`, `job_id` (32 hex = header job_id),
`mode:"A"|"B"|"C"`, `suite:1`, `image:{width,height}` (each multiple of
32 `[R§3.3]`, 256..2048), `steps` (1..64), `step_t_bits` (array of
`steps+1` hex-u64 f64 bit patterns, strictly decreasing from
`3FF0000000000000` (1.0) to `0000000000000000` (0.0): ZEONP `t` per
proofs §1.4), `sampler:"euler"`, `providers:{client_id, worker_id,
worker2_id:null|string, operator_hashes:[...]}`,
`tee_policy_sha512` (required iff mode C), `tensor_roles[]`
({role, dtype:int, shape:int[], data_sha256}: every tensor frame's
role declared here *before* transfer), `seed_commitment_sha256`
(SHA-256(seed ‖ job_id); the seed itself is never sent),
`max_tensor_bytes_client`, `max_tensor_bytes_worker` (≤ §4.1 caps).
Mode B additional: `servers[2]` provider entries with distinct
`operator_id` (§6.6). JSON numbers for `t` are forbidden (bits only):
float serialization ambiguity is designed out.

### 8.3 Sigma adapter obligation (worker)

The worker adapter MUST publish a table mapping each manifest
`step_t_bits[i]` to the runtime sigma actually used (e.g. sd.cpp
`--sigmas` `[R§3.3]`) and assert monotonic decrease in `t`. STEP_COMMIT
` t_end_bits` MUST equal a manifest entry. A mismatch is a worker bug,
not a negotiable variant (proofs §5 depends on this convention).

### 8.4 Flows (sketch; state machines in proofs §4/§7/§8)

Mode A: handshake → manifest(+ACK) → TENSOR_CONDITION → TENSOR_NOISE →
per-segment {STEP_COMMIT, TENSOR_LATENT} handoffs via client →
RESULT_LATENT(z_{t_cut or 0}) → RESULT_DONE → client VAE-decodes.
Mode B: handshakes C-S0, C-S1, S0-S1 → shares (SHARE_OFFER+TENSOR_*)
→ per step: S0↔S1 MPC_* rounds, velocity shares local update →
RESULT_LATENT shares → client reconstructs + decodes. Client MUST NOT
release both shares to the same endpoint (§6.6 independence). Shipped
Mode B scope is exact fixed-point int64 linear layers mod 2^64−59
(`y_A + y_B mod p` equals the plaintext fixed-point matmul); non-linear
DiT layers (RMSNorm/SiLU/Softmax) remain outside linear-layer 2PC scope
and are not secret-shared by this implementation.
Mode C: handshake → ATTESTATION_CHUNK* → (client verifies §7.3) →
FINISHED_CLIENT → KEY_RELEASE → manifest → tensors → RESULT_*.

## 9. schema.json

`contracts/schema.json` contains: `$defs` for `JobManifest`,
`FinishedPayload`, `ManifestAck`, `StepCommit`, `ResultDone`,
`ErrorPayload`, `PeerConfig`, `ProviderManifest`, `TeePolicy`,
`TensorRole`, `IdentityKeyEntry`, `VaultParams` (field-level mirror of
§7.4 binary), plus a top-level `constants` object mirroring §4.1/§5.2/
§8.1/§10 tables exactly. JSON payloads are validated against these defs
before use; binary layouts above are authoritative where they overlap.

## 10. Rust ↔ Python FFI (PyO3)

Module: `zeon_core` (Rust `crypto-core` crate exposes PyO3 module;
Python side imports `zeon_core`). All binary data crosses as `bytes`;
`str` args are UTF-8; integers are Python `int`. No `pickle` anywhere.

### 10.1 Rust → Python (consumed by client/worker Python glue)

```rust
#[pyclass] pub struct Client { /* config, vault state; not Clone */ }
#[pymethods] impl Client {
    #[new] fn new(config_json: &[u8]) -> PyResult<Client>;          // schema PeerConfig-set
    fn unlock_vault(&self, password: &[u8], vault: &[u8]) -> PyResult<()>; // §7.4
    fn unlock_vault_with_keyfile(&self, password: &[u8], vault: &[u8], keyfile: Option<&[u8]>) -> PyResult<()>; // §7.4 v2
    fn lock_vault(&self) -> PyResult<()>;
    fn client_session(&self, job_context_json: &[u8]) -> PyResult<Session>; // {job_id hex, mode, manifest_sha512 hex}
    fn set_provider(&self, obj: Py<PyAny>) -> PyResult<()>;        // §10.2
}
#[pyclass] pub struct Session { /* handshake+transport state */ }
#[pymethods] impl Session {
    fn state(&self) -> PyResult<String>;              // §6.4 state name
    fn next_outgoing(&self) -> PyResult<Option<Py<PyBytes>>>; // next handshake/ATTEST-wait frame, or None
    fn pending_attestation(&self) -> PyResult<Option<Py<PyBytes>>>; // Mode C evidence once complete
    fn attest_ok(&self, evidence_sha512_hex: &str) -> PyResult<()>; // gates FINISHED_CLIENT (§6.3)
    fn attest_reject(&self) -> PyResult<()>;
    fn inbound(&self, frame: &[u8]) -> PyResult<()>;
    fn seal(&self, msg_type: u8, payload: &[u8]) -> PyResult<Py<PyBytes>>;
    fn seal_handle(&self, msg_type: u8, handle: &SecretHandle) -> PyResult<Py<PyBytes>>;
    fn next_inbound_handle(&self) -> PyResult<Option<(u8, SecretHandle)>>;
    fn seal_key_release(&self) -> PyResult<Py<PyBytes>>; // Mode C §7.5 (also auto-sent after FINISHED_CLIENT)
    fn job_key(&self) -> PyResult<Option<Py<PyBytes>>>;
    fn provider_dit_segment(&self, manifest:&[u8], condition:&[u8], latent_in:&[u8], seg_index:u64) -> PyResult<(Py<PyBytes>, Py<PyBytes>)>; // §10.2 live provider callbacks
    fn verify_attestation_with_provider(&self, policy:&[u8]) -> PyResult<bool>; // Mode C provider.verify_attestation gate
    fn open(&self, frame: &[u8]) -> PyResult<(u8, Py<PyBytes>)>;  // (msg_type, real_payload)
    fn export_key(&self, label: &[u8]) -> PyResult<Py<PyBytes>>; // 32 B, §6.3 derivation with label
    fn close(&self) -> PyResult<()>;                   // idempotent, zeroizes
}
#[pyclass] pub struct SecretHandle { /* SecretVec: mlock + MADV_DONTDUMP + zeroize on drop; from_fd/from_file read without Python bytes */ }
#[pyfunction] fn argon2id_derive(password:&[u8], salt:&[u8], m_kib:u32, t:u32, p:u32) -> PyResult<Py<PyBytes>>;
#[pyfunction] fn slh_identity_generate() -> PyResult<(Py<PyBytes>, Py<PyBytes>)>; // (pk 64 B, secret 128 B)
#[pyfunction] fn identity_publics_all(x_seed:&[u8], mldsa_seed:&[u8], slh_sk:&[u8]) -> PyResult<(Py<PyBytes>, Py<PyBytes>, Py<PyBytes>)>;
#[pyfunction] fn check_provider_independence(a_json:&[u8], b_json:&[u8]) -> PyResult<()>; // 0x3002 on shared operator/parent
#[pyfunction] fn vault_create(password:&[u8], profile:u8) -> PyResult<Py<PyBytes>>; // §7.4 file bytes (tests/setup)
#[pyfunction] fn ztensor_build(dtype:u8, shape:&[u32], data:&[u8], flags:u8) -> PyResult<Py<PyBytes>>;
#[pyfunction] fn ztensor_parse(blob:&[u8]) -> PyResult<TensorInfo>; // pyclass attrs: dtype:int, shape:tuple[int,...], flags:int, sha256:bytes
```

Worker processes construct the mirror via
`zeon_core.Worker(config_json)` with `worker_session(job_context_json)`
with identical `Session` methods (dir roles flipped by config `role`
field: `"client"|"worker"|"server0"|"server1"` in job_context).

### 10.2 Python → Rust callbacks (provider protocol)

Rust calls these Python methods on the registered provider object
(duck-typed; missing method when needed ⇒ `PROVIDER_ERROR`):

```python
class InferenceProvider(Protocol):
    def encode_condition(self, manifest: bytes, prompt_utf8: bytes,
                         refs: list[bytes]) -> bytes: ...        # -> ZTENSOR1 bytes
    def noise_latent(self, manifest: bytes) -> bytes: ...          # -> ZTENSOR1 (client-seeded)
    def dit_segment(self, manifest: bytes, condition: bytes,
                    latent_in: bytes, seg_index: int) -> tuple[bytes, bytes]: ...
        # -> (ZTENSOR1 latent_out, STEP_COMMIT json bytes)     [worker side]
    def decode_latent(self, manifest: bytes, latent: bytes) -> bytes: ...
        # -> PNG bytes (RGBA preserved)                        [client side]
    def verify_attestation(self, evidence: bytes, policy: bytes,
                           attest_nonce: bytes) -> bool: ...       # Mode C; False ⇒ ATTESTATION_REJECT
    def mpc_round(self, manifest: bytes, incoming: bytes) -> bytes: ...  # Mode B servers (§8.1 types drive this)
```

Providers raise `zeon_core.ZeonError(code, msg)` (below) or any
exception carrying an int attribute `zeon_code`; Rust maps un-coded
exceptions to `PROVIDER_ERROR` and re-raises them as `ZeonError` to its
caller. Rust MUST NOT catch-and-continue after a provider error mid-job.

### 10.3 Errors (stable codes; u32)

Rust raises the `zeon_core.ZeonError` exception (attrs `code:int`,
`msg:str`). Codes (mirrored in schema.json):

```
0x0000 OK                    0x1013 MANIFEST_INVALID
0x1001 BAD_MAGIC             0x1014 TENSOR_HEADER_INVALID
0x1002 BAD_VERSION           0x1015 TENSOR_HASH_MISMATCH
0x1003 FRAME_TOO_LARGE       0x1016 TENSOR_TOO_LARGE
0x1004 FRAME_TRUNCATED       0x1017 FRAG_INVALID
0x1005 BAD_HEADER_CRC        0x1018 VAULT_PARAMS_INVALID
0x1006 SEQ_MISMATCH          0x1019 VAULT_UNWRAP_FAIL
0x1007 EPOCH_SKIP            0x2001 PROVIDER_ERROR
0x1008 AEAD_AUTH_FAIL        0x2002 PROVIDER_TIMEOUT (provider-side only in v1)
0x1009 BAD_PADDING_LEN       0x3001 MODE_NOT_ALLOWED
0x100A UNKNOWN_MSG_TYPE      0x3002 PROVIDER_NOT_INDEPENDENT
0x100B WRONG_DIRECTION       0x101A WEAK_PASSPHRASE
0x100C HANDSHAKE_STATE       0x101B COOKIE_INVALID
                             0x101C SLH_VERIFY_FAIL
                             0x101D HPKE_FAIL
0x100D X25519_BAD_POINT
0x100E MLKEM_FAIL            (incl. FINISHED key-confirmation failure)
0x100F MLDSA_VERIFY_FAIL
0x1010 TRANSCRIPT_MISMATCH
0x1011 PIN_MISMATCH
0x1012 ATTESTATION_REJECT
```

ERROR frames (§8.1) carry the same codes; a peer receiving ERROR MUST
close the job (no error-code negotiation).

## 11. Privacy labelling (normative)

User-facing mode descriptions MUST use proofs §9 language: Mode A =
"worker sees prompt-equivalent embeddings and can recompute the output
image (0-bit cryptographic privacy)"; Mode B = "cryptographic sharing
across two independent providers: feasible only in the scoped corner
of proofs §7.4"; Mode C = "hardware-attested (vendor-rooted) execution".
UIs MUST NOT describe Mode A cutoffs/permutations as privacy (proofs
§4.2/§6), and MUST warn when Mode B providers fail §4.4 independence
(including Kaggle+Colab pairs, proofs §4.3/Thm 3).

## 12. Conformance checklist for Sections 1–3

1. Round-trip vectors: frame build/parse for every bucket boundary
   (255/256/257 B payloads), CRC32C known-answer, nonce construction
   (§4.4) example pinned in tests.
2. Handshake interop: Rust↔Rust and Rust↔Python transcripts produce
   identical `h_final` for fixed test keys (canonical test: fixed
   ephemerals via test-only config: never in production builds).
3. Negative tests: every §10 code reachable by a crafted input.
4. No `pickle`/`torch.load` in tree (CI grep, §5).
5. ML-KEM/ML-DSA length assertions vs FIPS/library constants at startup
   (`[R§1.1]` caveat): fail closed on mismatch.
6. Mode B independence refusal (§6.6) and Mode C fail-closed gates
   (§7.3) covered by tests before any privacy claim ships.

## 13. Erratum 2026-12-14: PHANTOM-VEIL (HAYSTACK and MODE_B3)

This erratum appends PHANTOM-VEIL without changing any frozen layout in
§§4–7. Wire magic, header size and suite are unchanged. All new traffic
still runs over the real ZEONP TCP server (`worker-ram`); no plaintext
or unauthenticated socket path is introduced.

### 13.1 New modes (header mode byte, §4.2)

`3 = HAYSTACK` (manifest mode string `"HAYSTACK"`), `4 = MODE_B3`
(manifest mode string `"MODE_B3"`, alias `"B3"` accepted by the Rust
`Mode::from_name` parser only). HAYSTACK uses the C↔W channel exactly
like Mode A (single worker). MODE_B3 uses C↔S0/S1 channels plus the
S0↔S1 channel exactly like Mode B, including the mandatory
`check_provider_independence` refusal (`0x3002`) before share
generation whenever both provider manifests are present in the job
context. `MODE_B3` manifests require `worker2_id` (§8.2 rule extended).

### 13.2 New message types (§8.1 additions)

| Type | Name | Dir | Frag | Payload |
|---|---|---|---|---|
| 0x32 | HAYSTACK_BATCH | C→W (0) | yes | ZTENSOR1 batch, rank 2..4, leading axis = trajectory count 8..32 |
| 0x52 | HAYSTACK_RESULT | W→C (1) | yes | ZTENSOR1 batch, same shape as the batch |
| 0x43 | MODEB3_PEER_ROUND | S0↔S1 (2/3) | yes | `round_id u64LE ‖ count u32LE ‖ first[count] u64LE ‖ second[count] u64LE` (masked-opening shares) |

Unknown-type and wrong-direction handling is unchanged (`0x100A` /
`0x100B`). MODE_B3 client→worker bundles (§13.5) travel in
TENSOR_CONDITION (0x12) and responses in RESULT_LATENT (0x50), as in
Mode B.

### 13.3 Constant-rate shaped pump (§4 additions)

```
SHAPED_BUCKET_LEN = 65536          (exactly 2^16, a legal §4.3 bucket)
SHAPED_WIRE_LEN   = 65632          (= 64 + 65536 + 32)
SHAPED_REAL_CAP   = 65532          (= 65536 − LEN_PREFIX_LEN)
DEFAULT_SHAPING_TICK_MS = 50       (configurable; 0 disables shaping)
```

When shaping is enabled on a session (`set_shaping(tick_ms)`), every
`seal()` of a payload fitting `SHAPED_REAL_CAP` uses the forced
65536-byte bucket, and the pump (`queue_shaped` + `pump_tick`) emits
exactly one `SHAPED_WIRE_LEN` Dual-AEAD frame per tick in each
direction: the next queued data fragment if any, otherwise an
encrypted `MSG_CHAFF (0xFF)` frame with an empty real payload (random
bucket padding). Payloads larger than the shaped cap fragment into
65508-byte chunk-data fragments (`SHAPED_REAL_CAP − FRAG_HEADER_LEN`)
when queued through the pump. Receivers therefore accept variable
non-final fragment chunk sizes provided `offset` equals the number of
bytes buffered so far and `total_len` is consistent; legacy senders
(§4.8 maximal chunks) remain valid. Handshake-plain frames are never
shaped (no keys exist yet) and are excluded from shaped-traffic
analysis; all post-handshake shaped frames are byte-identical in
length across modalities and idle periods.

### 13.4 Universal modality codec (client-local, §5.3 producer)

`client-cachyos/src/zeon_client/modalities.py` defines the canonical
modalities and their Stage-1 model labels:

| Modality | Stage-1 label | Aliases |
|---|---|---|
| text | `Qwen4-35B-A3B` | `qwen4` |
| audio | `Qwen3-Omni` | `tts`, `asr`, `omni` |
| image | `Qwen-Image-2.1` | `qwen-image` |
| video | `Wan 2.2` | `wan`, `ltx`, `ltx-2.5` |

`ModalityCodec.encode` maps raw input (bytes or a Rust `SecretHandle`)
through a deterministic local expansion into one canonical F16
ZTENSOR1 of the configured latent shape for every modality, so dtype,
shape, flags and total length are identical on the wire; the remote
worker only ever receives the ZEONP-encrypted tensor. Stage-3
`decode` is likewise local (text/audio/image/video native bytes). The
deterministic expansion is a stub encoder standing in for the named
model weights, exactly like the existing deterministic text-encoder
stub; substituting a real model only changes the local producer of
the same canonical tensor, never the wire contract.

### 13.5 Haystack-N (§13.2 batch flow)

The client draws `N−1` decoy trajectories from a local bank, each
Gaussian decoy renormalised to the real trajectory's L2 norm, inserts
the real latent at a CSPRNG `real_slot ∈ [0, N)` kept only in a Rust
`SecretHandle` (`mlock` + `zeroize`, §10), and sends the shuffled
batch in one HAYSTACK_BATCH sequence to a single worker. The worker
executes its DiT step over the entire batch in RAM/VRAM, scrubs its
input buffers, and returns HAYSTACK_RESULT. The client extracts only
`real_slot` locally and zeroizes the remaining buffer. `N` MUST be in
8..32 (`HAYSTACK_INVALID 0x101F` otherwise, client and worker both
enforce). Privacy labelling: at best 1/N trajectory ambiguity for a
host inspecting VRAM: **no cryptographic privacy** (§11 extended:
Haystack = "single worker executes the whole batch; at best 1/N
trajectory ambiguity under full host inspection").

### 13.6 MODE_B3: limb-split Z2^64 2PC + SPDZ MACs

Ring `Z_{2^64}` (wrapping `u64` arithmetic; distinct from legacy Mode
B's `mod (2^64−59)` field shares, which are unchanged). Shapes are
rank-2 activations `[batch, d_model]`; `d_ff` is the FFN width;
`blocks` identical polynomial blocks (§13.6.3) run on both servers.

**13.6.1 Initial bundles (client → each server, once).**
Magic `ZB3S` ‖ `header_len u32LE` ‖ JSON `ModeB3BundleHeader`
(`batch, d_model, d_ff, blocks, triple_count`) ‖
`x_share[batch*d_model] u64LE` ‖ `gamma_share[batch*d_model] u64LE` ‖
`alpha_share u64LE` ‖ per-triple shares
`(a_i, b_i, c_i, gamma_a_i, gamma_b_i, gamma_c_i) u64LE` ×
`triple_count`, where `(a_i, b_i, c_i)` are that party's shares of a
Beaver triple (`c = a*b mod 2^64`), `gamma_*_i = alpha_i`-consistent
MAC shares (§13.6.4), and `triple_count` MUST equal
`blocks * (2*B²*d + 2*B² + 4*B*d + 3*B + 2*B*d_ff)`
(`B=batch`, `d=d_model`): the exact scalar-multiplication count of
the block program in §13.6.3. Responses use magic `ZB3R` ‖ header
(`ModeB3ResponseHeader`) ‖ `z_share` ‖ `gamma_z_share`, same lengths.

**13.6.2 Linear layers (local, zero network).** Each projection
`Q, K, V, Out, FFN_Up, FFN_Gate, FFN_Down` is computed locally per
party with exact 16-bit limb decomposition: every ring element splits
into four 16-bit limbs, limb products accumulate in `u128`, and the
low 64 bits are the exact `mod 2^64` result
(`(W·x_A + W·x_B) mod 2^64 == W·x mod 2^64`): the Rust
`limb_ring_matmul` (`crypto-core/src/phantom.rs`) and the worker
Python limb evaluator agree bit-exactly. Party 0 adds the public bias
to its value share; MAC shares add `alpha_i * bias` on both parties
(§13.6.4).

**13.6.3 Peer non-linearities (S0↔S1 ZEONP channel).** Each block is,
in order: polynomial RMSNorm surrogate, attention, residual,
polynomial RMSNorm surrogate, FFN with polynomial SiLU surrogate,
residual. Every multiplication of two secret-shared values is a
Beaver multiplication whose masked openings (`ε = x−a`, `δ = y−b`, one
MODEB3_PEER_ROUND batch per multiplication group) are exchanged
directly between the workers over the authenticated server-server
ZEONP channel; triple shares are consumed in the identical program
order by both parties. Public-coefficient polynomials (Q16 ring
constants, `ring(c) = c mod 2^64`):
`poly_rms(s) = 98304 − 65536*s + 32768*s²` applied to
`s = Σ x_i²` per row, then `h_i = x_i * poly_rms(s)`;
attention scores `* 65536`, weights from `ssq = score²` row sums `r`
via `pinv(r) = 131072 − 196608*r + 65536*r²`;
`silu_poly(t) = 16384*t² + 32768*t`. These polynomial surrogates are
the *defined* MODE_B3 block semantics (both parties and the plain
reference compute the identical ring function); no claim of exact
float RMSNorm/softmax/SiLU fidelity is made. Scoped limitation:
Beaver triples are client-generated correlated randomness delivered
inside the initial bundles (part of the one-time client upload);
their *evaluation* (masked openings, share updates) is peer-to-peer
between the workers, and the client sends nothing further.

**13.6.4 SPDZ MACs.** The client generates an odd per-job
`alpha ∈ Z_{2^64}` in Rust (`spdz_alpha_generate`, CSPRNG, kept in a
`SecretHandle`), secret-shares `alpha = alpha_0 + alpha_1` between
the servers, and shares `gamma = alpha*x` alongside `x`. MAC shares
propagate locally through linear layers and public-coefficient
combinations, and through each Beaver multiplication as
`gamma_z_i = gamma_c_i + ε*gamma_b_i + δ*gamma_a_i + ε*δ*alpha_i`.
Before any local decoding the client verifies, in constant time in
Rust (`subtle`, `spdz_verify`),
`(gamma_A + gamma_B) ≡ alpha * (z_A + z_B) (mod 2^64)` elementwise;
any mismatch aborts with `SPDZ_MAC_FAIL (0x101E)` before decoding.
Provider independence (`0x3002`) is enforced before share generation
exactly as in Mode B (§6.6, §13.1).

### 13.7 Privacy labelling (§11 additions)

MODE_B3 = "limb-split Z2^64 two-server 2PC with peer non-linearities
and SPDZ MACs across two independent providers (scoped polynomial
block semantics)". UIs MUST NOT describe Haystack as cryptographic
privacy, and MUST NOT describe MODE_B3 masked openings as revealing
activations: openings reveal only `x − a` for client-supplied
one-time masks `a` unknown to either server individually.
