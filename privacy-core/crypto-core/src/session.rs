use crate::config::hex_encode;
use crate::config::{JobContext, NodeConfig};
use crate::error::{CryptoError, Result};
use crate::frame::{
    Channel, FLAG_CHAFF, FLAG_FRAGMENTED, FLAG_HANDSHAKE_PLAIN, FLAG_PADDED, FRAG_HEADER_LEN,
    HEADER_LEN, Header, MAX_FRAME_LEN, MAX_HS_PAYLOAD, MAX_REAL_PER_FRAME, MSG_ATTESTATION_CHUNK,
    MSG_CHAFF, MSG_CLOSE, MSG_COOKIE_REPLY, MSG_COOKIE_REQUEST, MSG_ERROR, MSG_FINISHED_CLIENT,
    MSG_FINISHED_SERVER, MSG_HELLO_CLIENT, MSG_HELLO_SERVER, MSG_JOB_MANIFEST, MSG_KEY_RELEASE,
    Mode, NodeRole, REKEY_FRAME_LIMIT, SHAPED_BUCKET_LEN, SHAPED_REAL_CAP, bucket_for_real,
    bucket_valid, direction_allowed, is_frag_type, is_known_msg_type, nonce12, nonce24,
};
use crate::identity::{
    FRODO_CT_LEN, FRODO_PK_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN, SLH_PK_LEN, SLH_SIG_LEN,
    check_library_lengths, ct_eq, dual_hash, frodo_decapsulate, frodo_encapsulate, frodo_keypair,
    lp_field, sha512, slh_verify,
};
use crate::secret::{Key32, SecretVec, fill_random, wipe};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::aead::{KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use ml_kem::DecapsulationKey1024;
use ml_kem::EncapsulationKey1024;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

const HELLO_CLIENT_LEN: usize = 23320;
const HELLO_SERVER_WITHOUT_SIG: usize = 23460;
const HELLO_SERVER_MLDSA_OFF: usize = HELLO_SERVER_WITHOUT_SIG;
const HELLO_SERVER_SLH_OFF: usize = HELLO_SERVER_WITHOUT_SIG + 4627;
const HELLO_SERVER_LEN: usize = HELLO_SERVER_SLH_OFF + SLH_SIG_LEN;
const COOKIE_REQUEST_LEN: usize = 32;
const COOKIE_REPLY_LEN: usize = 72;
const COOKIE_BUCKET_SECS: u64 = 60;
const MAX_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;
const FRAG_CHUNK_DATA: usize = MAX_REAL_PER_FRAME - FRAG_HEADER_LEN;

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

pub fn x25519_shared(secret: &[u8; 32], peer_pk: &[u8; 32]) -> Result<[u8; 32]> {
    let out = x25519_dalek::x25519(*secret, *peer_pk);
    if crate::identity::ct_eq(&out, &[0u8; 32]) {
        return Err(CryptoError::X25519BadPoint);
    }
    Ok(out)
}

fn dk_from_seed(seed: &[u8]) -> DecapsulationKey1024 {
    let mut arr = ml_kem::Seed::default();
    arr.copy_from_slice(seed);
    DecapsulationKey1024::from_seed(arr)
}

fn encapsulate_to(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if ek_bytes.len() != MLKEM_EK_LEN {
        return Err(CryptoError::MlkemFail);
    }
    let mut arr = ml_kem::kem::Key::<EncapsulationKey1024>::default();
    arr.copy_from_slice(ek_bytes);
    let ek = EncapsulationKey1024::new(&arr).map_err(|_| CryptoError::MlkemFail)?;
    let (ct, ss) = ek.encapsulate();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    Ok((ct.to_vec(), out))
}

fn decapsulate(dk: &DecapsulationKey1024, ct: &[u8]) -> Result<[u8; 32]> {
    if ct.len() != MLKEM_CT_LEN {
        return Err(CryptoError::MlkemFail);
    }
    let mut arr = ml_kem::kem::Ciphertext::<ml_kem::MlKem1024>::default();
    arr.copy_from_slice(ct);
    let ss = dk.decapsulate(&arr);
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut a = [0u8; 64];
    a.copy_from_slice(&out);
    a
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Init,
    CookieSent,
    HelloSent,
    KeysDerived,
    AttestWait,
    Established,
    Closed,
}

impl SessionState {
    pub fn name(self) -> &'static str {
        match self {
            SessionState::Init => "INIT",
            SessionState::CookieSent => "COOKIE_SENT",
            SessionState::HelloSent => "HELLO_SENT",
            SessionState::KeysDerived => "KEYS_DERIVED",
            SessionState::AttestWait => "ATTEST_WAIT",
            SessionState::Established => "ESTABLISHED",
            SessionState::Closed => "CLOSED",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct FinishedPayload {
    v: u32,
    role: String,
    transcript_sha512: String,
    sig: String,
    sig_slh: String,
}

#[derive(Serialize, Deserialize)]
struct ErrorPayload {
    code: u32,
    msg: String,
}

struct Reassembly {
    msg_type: u8,
    frag_count: u32,
    total_len: u64,
    next_index: u32,
    buf: Vec<u8>,
}

struct ShapedItem {
    msg_type: u8,
    real: Vec<u8>,
    extra_flags: u8,
}

pub struct Session {
    role: NodeRole,
    initiator: bool,
    send_dir: u8,
    recv_dir: u8,
    peer_role_name: &'static str,
    node_id: String,
    config: NodeConfig,
    job: JobContext,
    state: SessionState,
    close_code: u32,
    outgoing: VecDeque<Vec<u8>>,
    inbound_buffer: Vec<u8>,
    inbound_app: VecDeque<(u8, Vec<u8>)>,
    seen_frame_ids: HashSet<[u8; 16]>,
    send_seq: u64,
    send_in_epoch: u64,
    recv_seq: u64,
    epoch: u32,
    recv_epoch: u32,
    ck: Option<SecretVec>,
    send_inner: Option<Key32>,
    send_outer: Option<Key32>,
    recv_inner: Option<Key32>,
    recv_outer: Option<Key32>,
    h_final: Option<[u8; 64]>,
    hs_handle: [u8; 16],
    wire_handle: [u8; 16],
    client_hello_payload: Vec<u8>,
    cookie_nonce: [u8; 32],
    cookie_bucket: u64,
    cookie_tag: [u8; 32],
    eph_x: Option<Key32>,
    eph_mlkem_seed: Option<SecretVec>,
    eph_mlkem_dk: Option<DecapsulationKey1024>,
    eph_frodo_sk: Option<SecretVec>,
    tee_hpke_sk: Option<SecretVec>,
    tee_hpke_pk: [u8; 32],
    job_key: Option<Key32>,
    peer_finished: bool,
    own_finished_sent: bool,
    attest_expected: Option<[u8; 64]>,
    attest_evidence: SecretVec,
    attest_complete: bool,
    reassembly: Option<Reassembly>,
    chaff_every: u64,
    chaff_payload_size: usize,
    data_since_chaff: u64,
    shaping_enabled: bool,
    shaping_tick_ms: u64,
    next_pump_at: Option<Instant>,
    shaped_pending: VecDeque<ShapedItem>,
}

impl Session {
    pub fn new(config: NodeConfig, job: JobContext, channel: Channel) -> Result<Self> {
        check_library_lengths()?;
        if job.job_id == [0u8; 16] {
            return Err(CryptoError::HandshakeState);
        }
        if !config.peer.allowed_modes.contains(&job.mode) {
            return Err(CryptoError::ModeNotAllowed);
        }
        let role = job.role_override.unwrap_or(config.role);
        let (initiator, send_dir, recv_dir) = match (channel, role) {
            (Channel::ClientWorker, NodeRole::Client) => (true, 0u8, 1u8),
            (Channel::ClientWorker, NodeRole::Worker)
            | (Channel::ClientWorker, NodeRole::Server0)
            | (Channel::ClientWorker, NodeRole::Server1) => (false, 1u8, 0u8),
            (Channel::ServerServer, NodeRole::Server0) => (true, 2u8, 3u8),
            (Channel::ServerServer, NodeRole::Server1) => (false, 3u8, 2u8),
            _ => return Err(CryptoError::ModeNotAllowed),
        };
        match job.mode {
            Mode::B | Mode::B3 => {
                if role == NodeRole::Worker {
                    return Err(CryptoError::ModeNotAllowed);
                }
            }
            Mode::A | Mode::C | Mode::Haystack => {
                if channel != Channel::ClientWorker
                    || role == NodeRole::Server0
                    || role == NodeRole::Server1
                {
                    return Err(CryptoError::ModeNotAllowed);
                }
            }
            Mode::None => return Err(CryptoError::ModeNotAllowed),
        }
        if job.mode == Mode::C {
            let tee_ok = if initiator {
                config.peer.tee_policy_sha512.is_some()
            } else {
                config.own_tee_policy_sha512.is_some()
            };
            if !tee_ok {
                return Err(CryptoError::ModeNotAllowed);
            }
        }
        if (job.mode == Mode::B || job.mode == Mode::B3)
            && let (Some(a), Some(b)) = (&job.provider_a, &job.provider_b)
        {
            crate::config::check_provider_independence(a, b)?;
        }
        let peer_role_name = config.peer.role.name();
        let node_id = config.node_id.clone();
        let mut session = Self {
            role,
            initiator,
            send_dir,
            recv_dir,
            peer_role_name,
            node_id,
            config,
            job,
            state: SessionState::Init,
            close_code: 0,
            outgoing: VecDeque::new(),
            inbound_buffer: Vec::new(),
            inbound_app: VecDeque::new(),
            seen_frame_ids: HashSet::new(),
            send_seq: 0,
            send_in_epoch: 0,
            recv_seq: 0,
            epoch: 0,
            recv_epoch: 0,
            ck: None,
            send_inner: None,
            send_outer: None,
            recv_inner: None,
            recv_outer: None,
            h_final: None,
            hs_handle: [0u8; 16],
            wire_handle: [0u8; 16],
            client_hello_payload: Vec::new(),
            cookie_nonce: [0u8; 32],
            cookie_bucket: 0,
            cookie_tag: [0u8; 32],
            eph_x: None,
            eph_mlkem_seed: None,
            eph_mlkem_dk: None,
            eph_frodo_sk: None,
            tee_hpke_sk: None,
            tee_hpke_pk: [0u8; 32],
            job_key: None,
            peer_finished: false,
            own_finished_sent: false,
            attest_expected: None,
            attest_evidence: SecretVec::zeros(0),
            attest_complete: false,
            reassembly: None,
            chaff_every: 0,
            chaff_payload_size: 512,
            data_since_chaff: 0,
            shaping_enabled: false,
            shaping_tick_ms: 0,
            next_pump_at: None,
            shaped_pending: VecDeque::new(),
        };
        let prologue = session.prologue_hash_for_peer();
        let hs = hmac_sha512(&prologue, b"ZEONP1 handle-hs");
        session.hs_handle.copy_from_slice(&hs[0..16]);
        session.wire_handle = session.hs_handle;
        if initiator {
            session.build_cookie_request()?;
            session.state = SessionState::CookieSent;
        }
        Ok(session)
    }

    pub fn client(config: NodeConfig, job: JobContext) -> Result<Self> {
        Self::new(config, job, Channel::ClientWorker)
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn state_name(&self) -> &'static str {
        self.state.name()
    }

    pub fn is_established(&self) -> bool {
        self.state == SessionState::Established
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn job_id(&self) -> &[u8; 16] {
        &self.job.job_id
    }

    pub fn mode(&self) -> Mode {
        self.job.mode
    }

    fn prologue_hash_for_peer(&self) -> [u8; 64] {
        let (
            client_id,
            worker_id,
            provider_hash,
            tee_hash,
            client_x,
            worker_x,
            client_mldsa,
            worker_mldsa,
            client_slh,
            worker_slh,
        ) = if self.initiator {
            (
                self.node_id.as_str(),
                self.config.peer.peer_id.as_str(),
                self.config.peer.provider_manifest_sha512,
                self.config.peer.tee_policy_sha512,
                self.config.identity.x_pk.to_vec(),
                self.config.peer.x25519_static_pk.to_vec(),
                self.config.identity.mldsa_pk.clone(),
                self.config.peer.mldsa87_pk.clone(),
                self.config.identity.slh_pk.clone(),
                self.config.peer.slh_dsa_pk.clone(),
            )
        } else {
            (
                self.config.peer.peer_id.as_str(),
                self.node_id.as_str(),
                self.config.own_provider_manifest_sha512,
                self.config.own_tee_policy_sha512,
                self.config.peer.x25519_static_pk.to_vec(),
                self.config.identity.x_pk.to_vec(),
                self.config.peer.mldsa87_pk.clone(),
                self.config.identity.mldsa_pk.clone(),
                self.config.peer.slh_dsa_pk.clone(),
                self.config.identity.slh_pk.clone(),
            )
        };
        let tee = tee_hash.unwrap_or([0u8; 64]);
        let mut p0 = Vec::new();
        p0.extend_from_slice(&lp_field(b"ZEONP1"));
        p0.push(0x01);
        p0.push(self.job.mode.byte());
        p0.extend_from_slice(&lp_field(&self.job.job_id));
        p0.extend_from_slice(&lp_field(&self.job.manifest_sha512));
        p0.extend_from_slice(&lp_field(&provider_hash));
        p0.extend_from_slice(&lp_field(&tee));
        p0.extend_from_slice(&lp_field(client_id.as_bytes()));
        p0.extend_from_slice(&lp_field(worker_id.as_bytes()));
        p0.extend_from_slice(&lp_field(&client_x));
        p0.extend_from_slice(&lp_field(&worker_x));
        p0.extend_from_slice(&lp_field(&client_mldsa));
        p0.extend_from_slice(&lp_field(&worker_mldsa));
        p0.extend_from_slice(&lp_field(&client_slh));
        p0.extend_from_slice(&lp_field(&worker_slh));
        sha512(&p0)
    }

    fn handle_for_epoch(&self, epoch: u32) -> Result<[u8; 16]> {
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let mut msg = Vec::with_capacity(24);
        msg.extend_from_slice(b"ZEONP1 handle");
        msg.extend_from_slice(&epoch.to_be_bytes());
        let mac = hmac_sha512(&h_final, &msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac[0..16]);
        Ok(out)
    }

    fn cookie_bucket_now() -> u64 {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        secs / COOKIE_BUCKET_SECS
    }

    fn cookie_key(&self) -> [u8; 32] {
        let mut material = Vec::new();
        material.extend_from_slice(self.config.identity.x_seed.as_slice());
        material.extend_from_slice(self.config.identity.mldsa_seed.as_slice());
        material.extend_from_slice(self.config.identity.slh_sk.as_slice());
        blake3::derive_key("ZEONP1 cookie key v1", &material)
    }

    fn cookie_tag(&self, nonce: &[u8; 32], bucket: u64) -> [u8; 32] {
        let mut data = Vec::with_capacity(32 + 8 + 16);
        data.extend_from_slice(nonce);
        data.extend_from_slice(&bucket.to_be_bytes());
        data.extend_from_slice(&self.job.job_id);
        *blake3::keyed_hash(&self.cookie_key(), &data).as_bytes()
    }

    fn build_cookie_request(&mut self) -> Result<()> {
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce)?;
        self.cookie_nonce = nonce;
        let frame = self.hs_frame(MSG_COOKIE_REQUEST, &nonce)?;
        self.outgoing.push_back(frame);
        Ok(())
    }

    fn random_frame_id() -> Result<[u8; 16]> {
        let mut id = [0u8; 16];
        fill_random(&mut id)?;
        Ok(id)
    }

    fn hs_frame(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let header = Header {
            msg_type,
            flags: FLAG_HANDSHAKE_PLAIN,
            mode: Mode::None,
            total_len: (HEADER_LEN + payload.len()) as u32,
            job_id: self.hs_handle,
            frame_id: Self::random_frame_id()?,
            seq: self.send_seq,
            epoch: 0,
            dir: self.send_dir,
        };
        self.send_seq += 1;
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&header.to_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    fn build_client_hello(&mut self) -> Result<()> {
        let prologue_hash = self.prologue_hash_for_peer();
        let eph_x = Key32::random()?;
        let eph_pk = x25519_public(eph_x.as_bytes());
        let seed = SecretVec::random(64)?;
        let dk = dk_from_seed(seed.as_slice());
        let ek = dk.encapsulation_key().to_bytes().to_vec();
        if ek.len() != MLKEM_EK_LEN {
            return Err(CryptoError::internal("ml-kem ek length mismatch"));
        }
        let (frodo_pk, frodo_sk) = frodo_keypair()?;
        let nonce = self.cookie_nonce;
        let mut payload = Vec::with_capacity(HELLO_CLIENT_LEN);
        payload.extend_from_slice(&eph_pk);
        payload.extend_from_slice(&ek);
        payload.extend_from_slice(&frodo_pk);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&self.cookie_bucket.to_be_bytes());
        payload.extend_from_slice(&self.cookie_tag);
        payload.extend_from_slice(&self.config.identity.x_pk);
        payload.extend_from_slice(&self.config.peer.x25519_static_pk);
        payload.extend_from_slice(&prologue_hash);
        debug_assert_eq!(payload.len(), HELLO_CLIENT_LEN);
        self.client_hello_payload = payload.clone();
        self.eph_x = Some(eph_x);
        self.eph_mlkem_seed = Some(seed);
        self.eph_mlkem_dk = Some(dk);
        self.eph_frodo_sk = Some(frodo_sk);
        let frame = self.hs_frame(MSG_HELLO_CLIENT, &payload)?;
        self.outgoing.push_back(frame);
        Ok(())
    }

    fn derive_epoch_keys(&mut self) -> Result<()> {
        let ck = self.ck.as_ref().ok_or(CryptoError::HandshakeState)?;
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let hk = Hkdf::<Sha512>::from_prk(ck.as_slice())
            .map_err(|_| CryptoError::internal("hkdf prk rejected"))?;
        let derive = |label: &[u8], dir: u8, epoch: u32| -> Result<Key32> {
            let mut info = Vec::with_capacity(label.len() + 1 + 4 + 64);
            info.extend_from_slice(label);
            info.push(dir);
            info.extend_from_slice(&epoch.to_be_bytes());
            info.extend_from_slice(&h_final);
            let mut okm = [0u8; 32];
            hk.expand(&info, &mut okm)
                .map_err(|_| CryptoError::internal("hkdf expand failed"))?;
            Ok(Key32::from_array(okm))
        };
        let send_inner = derive(b"ZEONP1 dir-inner", self.send_dir, self.epoch)?;
        let send_outer = derive(b"ZEONP1 dir-outer", self.send_dir, self.epoch)?;
        let recv_inner = derive(b"ZEONP1 dir-inner", self.recv_dir, self.epoch)?;
        let recv_outer = derive(b"ZEONP1 dir-outer", self.recv_dir, self.epoch)?;
        self.send_inner = Some(send_inner);
        self.send_outer = Some(send_outer);
        self.recv_inner = Some(recv_inner);
        self.recv_outer = Some(recv_outer);
        Ok(())
    }

    fn install_keys(
        &mut self,
        ikm: &SecretVec,
        h_pre: &[u8; 64],
        mldsa_sig: &[u8],
        slh_sig: &[u8],
    ) -> Result<()> {
        let h_final = dual_hash(&[h_pre, mldsa_sig, slh_sig]);
        let prk = hmac_sha512(&[0u8; 64], ikm.as_slice());
        let mut prk_vec = SecretVec::from_vec(prk.to_vec());
        let hk = Hkdf::<Sha512>::from_prk(&prk)
            .map_err(|_| CryptoError::internal("hkdf prk rejected"))?;
        let mut info = Vec::with_capacity(16);
        info.extend_from_slice(b"ZEONP1 ck0");
        info.extend_from_slice(&h_final);
        let mut ck0 = SecretVec::zeros(64);
        hk.expand(&info, ck0.as_mut_slice())
            .map_err(|_| CryptoError::internal("hkdf expand failed"))?;
        prk_vec.wipe();
        self.h_final = Some(h_final);
        self.ck = Some(ck0);
        self.epoch = 0;
        self.recv_epoch = 0;
        self.wire_handle = self.handle_for_epoch(0)?;
        self.derive_epoch_keys()
    }

    fn advance_epoch(&mut self) -> Result<()> {
        let ck = self.ck.as_ref().ok_or(CryptoError::HandshakeState)?;
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let next_epoch = self.epoch.checked_add(1).ok_or(CryptoError::EpochSkip)?;
        let hk = Hkdf::<Sha512>::from_prk(ck.as_slice())
            .map_err(|_| CryptoError::internal("hkdf prk rejected"))?;
        let mut info = Vec::with_capacity(24);
        info.extend_from_slice(b"ZEONP1 ratchet");
        info.extend_from_slice(&next_epoch.to_be_bytes());
        info.extend_from_slice(&h_final);
        let mut next_ck = SecretVec::zeros(64);
        hk.expand(&info, next_ck.as_mut_slice())
            .map_err(|_| CryptoError::internal("hkdf expand failed"))?;
        self.ck = Some(next_ck);
        self.epoch = next_epoch;
        self.recv_epoch = next_epoch;
        self.send_seq = 0;
        self.send_in_epoch = 0;
        self.recv_seq = 0;
        self.seen_frame_ids.clear();
        self.wire_handle = self.handle_for_epoch(next_epoch)?;
        self.derive_epoch_keys()
    }

    fn maybe_advance_before_send(&mut self) -> Result<()> {
        if self.ck.is_some() && self.send_in_epoch >= REKEY_FRAME_LIMIT {
            self.advance_epoch()?;
        }
        Ok(())
    }

    fn seal_aead_inner(
        &mut self,
        msg_type: u8,
        real: &[u8],
        extra_flags: u8,
        forced_bucket: Option<usize>,
    ) -> Result<Vec<u8>> {
        if real.len() > MAX_REAL_PER_FRAME {
            return Err(CryptoError::FrameTooLarge);
        }
        self.maybe_advance_before_send()?;
        let bucket = match forced_bucket {
            Some(b) => {
                if !bucket_valid(b) || b < real.len() + 4 {
                    return Err(CryptoError::BadPaddingLen);
                }
                b
            }
            None => bucket_for_real(real.len())?,
        };
        let mut plain = SecretVec::zeros(bucket);
        plain.as_mut_slice()[0..4].copy_from_slice(&(real.len() as u32).to_le_bytes());
        plain.as_mut_slice()[4..4 + real.len()].copy_from_slice(real);
        if bucket > 4 + real.len() {
            fill_random(&mut plain.as_mut_slice()[4 + real.len()..])?;
        }
        let header = Header {
            msg_type,
            flags: FLAG_PADDED | extra_flags,
            mode: self.job.mode,
            total_len: (HEADER_LEN + bucket + 32) as u32,
            job_id: self.wire_handle,
            frame_id: Self::random_frame_id()?,
            seq: self.send_seq,
            epoch: self.epoch,
            dir: self.send_dir,
        };
        let header_bytes = header.to_bytes();
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let mut aad = Vec::with_capacity(HEADER_LEN + 64);
        aad.extend_from_slice(&header_bytes);
        aad.extend_from_slice(&h_final);
        let n12 = nonce12(self.send_dir, self.epoch, self.send_seq);
        let n24 = nonce24(self.send_dir, self.epoch, self.send_seq);
        let inner_key = self
            .send_inner
            .as_ref()
            .ok_or(CryptoError::HandshakeState)?;
        let outer_key = self
            .send_outer
            .as_ref()
            .ok_or(CryptoError::HandshakeState)?;
        let mut nonce24_arr: XNonce = XNonce::default();
        nonce24_arr.copy_from_slice(&n24);
        let inner_cipher = XChaCha20Poly1305::new_from_slice(inner_key.as_bytes())
            .map_err(|_| CryptoError::internal("invalid inner aead key"))?;
        let inner_ct = inner_cipher
            .encrypt(
                &nonce24_arr,
                Payload {
                    msg: plain.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::internal("inner aead encrypt failed"))?;
        plain.wipe();
        let mut nonce12_arr: aes_gcm_siv::Nonce = aes_gcm_siv::Nonce::default();
        nonce12_arr.copy_from_slice(&n12);
        let outer_cipher = aes_gcm_siv::Aes256GcmSiv::new_from_slice(outer_key.as_bytes())
            .map_err(|_| CryptoError::internal("invalid outer aead key"))?;
        use aes_gcm_siv::aead::Aead as _;
        let outer_ct = outer_cipher
            .encrypt(
                &nonce12_arr,
                Payload {
                    msg: &inner_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::internal("outer aead encrypt failed"))?;
        self.send_seq += 1;
        self.send_in_epoch += 1;
        let mut frame = Vec::with_capacity(HEADER_LEN + outer_ct.len());
        frame.extend_from_slice(&header_bytes);
        frame.extend_from_slice(&outer_ct);
        Ok(frame)
    }

    fn build_finished_frame(&mut self) -> Result<()> {
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let (msg_type, label): (u8, &[u8]) = if self.initiator {
            (MSG_FINISHED_CLIENT, b"ZEONP1 finished-client")
        } else {
            (MSG_FINISHED_SERVER, b"ZEONP1 finished-worker")
        };
        let mut sig_msg = lp_field(label);
        sig_msg.extend_from_slice(&h_final);
        let sig = self.config.identity.sign(&sig_msg)?;
        let slh_label: &[u8] = if self.initiator {
            b"ZEONP1 finished-client-slh"
        } else {
            b"ZEONP1 finished-worker-slh"
        };
        let mut slh_msg = lp_field(slh_label);
        slh_msg.extend_from_slice(&h_final);
        let sig_slh = self.config.identity.sign_slh(&slh_msg)?;
        let payload = FinishedPayload {
            v: 1,
            role: self.role.name().to_string(),
            transcript_sha512: hex_encode(&h_final),
            sig: hex_encode(&sig),
            sig_slh: hex_encode(&sig_slh),
        };
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|_| CryptoError::internal("finished encode failed"))?;
        let frame = self.seal_aead_inner(msg_type, &payload_bytes, 0, None)?;
        self.own_finished_sent = true;
        self.outgoing.push_back(frame);
        if self.initiator && self.job.mode == Mode::C {
            let release = self.build_key_release_frame()?;
            self.outgoing.push_back(release);
        }
        Ok(())
    }

    fn hpke_info(&self) -> Result<Vec<u8>> {
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let attest = self.attest_nonce()?;
        let mut buf = Vec::with_capacity(24 + 64 + 32);
        buf.extend_from_slice(b"ZEONP1 hpke info");
        buf.extend_from_slice(&h_final);
        buf.extend_from_slice(&attest);
        Ok(sha512(&buf).to_vec())
    }

    pub fn build_key_release_frame(&mut self) -> Result<Vec<u8>> {
        use hpke::Deserializable as _;
        use hpke::Serializable as _;
        use hpke::kem::X25519HkdfSha256;
        if self.job.mode != Mode::C || self.tee_hpke_pk == [0u8; 32] {
            return Err(CryptoError::HpkeFail);
        }
        let recipient = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&self.tee_hpke_pk)
            .map_err(|_| CryptoError::HpkeFail)?;
        let k_job = Key32::random()?;
        let info = self.hpke_info()?;
        let (enc, ct) = hpke::single_shot_seal::<
            hpke::aead::ChaCha20Poly1305,
            hpke::kdf::HkdfSha512,
            X25519HkdfSha256,
        >(
            &hpke::OpModeS::Base,
            &recipient,
            &info,
            k_job.as_bytes(),
            &self.job.job_id,
        )
        .map_err(|_| CryptoError::HpkeFail)?;
        let payload = serde_json::json!({
            "hpke_enc_b64": B64.encode(enc.to_bytes()),
            "hpke_ct_b64": B64.encode(&ct),
        });
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|_| CryptoError::internal("key release encode failed"))?;
        let frame = self.seal_aead_inner(MSG_KEY_RELEASE, &payload_bytes, 0, None)?;
        Ok(frame)
    }

    pub fn seal_key_release(&mut self) -> Result<Vec<u8>> {
        self.build_key_release_frame()
    }

    pub fn job_key(&self) -> Option<Vec<u8>> {
        self.job_key.as_ref().map(|k| k.as_bytes().to_vec())
    }

    fn handle_key_release(&mut self, real: &[u8]) -> Result<()> {
        use hpke::Deserializable as _;
        use hpke::kem::X25519HkdfSha256;
        if self.job.mode != Mode::C {
            return Err(CryptoError::HandshakeState);
        }
        let sk_bytes = self.tee_hpke_sk.as_ref().ok_or(CryptoError::HpkeFail)?;
        let value: serde_json::Value =
            serde_json::from_slice(real).map_err(|_| CryptoError::HpkeFail)?;
        let enc_b64 = value
            .get("hpke_enc_b64")
            .and_then(|v| v.as_str())
            .ok_or(CryptoError::HpkeFail)?;
        let ct_b64 = value
            .get("hpke_ct_b64")
            .and_then(|v| v.as_str())
            .ok_or(CryptoError::HpkeFail)?;
        let enc_bytes = B64.decode(enc_b64).map_err(|_| CryptoError::HpkeFail)?;
        let ct = B64.decode(ct_b64).map_err(|_| CryptoError::HpkeFail)?;
        let enc = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&enc_bytes)
            .map_err(|_| CryptoError::HpkeFail)?;
        let sk = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(sk_bytes.as_slice())
            .map_err(|_| CryptoError::HpkeFail)?;
        let info = self.hpke_info()?;
        let pt = hpke::single_shot_open::<
            hpke::aead::ChaCha20Poly1305,
            hpke::kdf::HkdfSha512,
            X25519HkdfSha256,
        >(
            &hpke::OpModeR::Base,
            &sk,
            &enc,
            &info,
            &ct,
            &self.job.job_id,
        )
        .map_err(|_| CryptoError::HpkeFail)?;
        self.job_key = Some(Key32::from_slice(&pt).map_err(|_| CryptoError::HpkeFail)?);
        Ok(())
    }

    pub fn next_outgoing(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    pub fn export_key(&self, label: &[u8]) -> Result<[u8; 32]> {
        let ck = self.ck.as_ref().ok_or(CryptoError::HandshakeState)?;
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let hk = Hkdf::<Sha512>::from_prk(ck.as_slice())
            .map_err(|_| CryptoError::internal("hkdf prk rejected"))?;
        let mut info = Vec::with_capacity(label.len() + 64);
        info.extend_from_slice(label);
        info.extend_from_slice(&h_final);
        let mut okm = [0u8; 32];
        hk.expand(&info, &mut okm)
            .map_err(|_| CryptoError::internal("hkdf expand failed"))?;
        Ok(okm)
    }

    pub fn attest_nonce(&self) -> Result<Vec<u8>> {
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let mut buf = Vec::with_capacity(16 + 64 + 16);
        buf.extend_from_slice(b"ZEONP1 attest");
        buf.extend_from_slice(&h_final);
        buf.extend_from_slice(&self.job.job_id);
        Ok(sha512(&buf)[0..32].to_vec())
    }

    pub fn set_attestation_evidence(&mut self, evidence: &[u8]) {
        self.attest_evidence = SecretVec::from_vec(evidence.to_vec());
    }

    pub fn pending_attestation(&self) -> Option<Vec<u8>> {
        if self.attest_complete {
            Some(self.attest_evidence.as_slice().to_vec())
        } else {
            None
        }
    }

    pub fn attest_ok(&mut self, evidence_sha512_hex: &str) -> Result<()> {
        if self.state != SessionState::AttestWait {
            return Err(CryptoError::HandshakeState);
        }
        let claimed = crate::config::hex_decode(evidence_sha512_hex, 64)
            .map_err(|_| CryptoError::AttestationReject)?;
        let actual = sha512(self.attest_evidence.as_slice());
        let expected_ok = match self.attest_expected {
            Some(e) => ct_eq(&e, &actual),
            None => false,
        };
        if self.attest_evidence.is_empty() {
            self.close_with(CryptoError::AttestationReject.code());
            return Err(CryptoError::AttestationReject);
        }
        if !expected_ok || !ct_eq(&claimed, &actual) {
            self.close_with(CryptoError::AttestationReject.code());
            return Err(CryptoError::AttestationReject);
        }
        self.attest_complete = true;
        self.build_finished_frame()?;
        self.state = if self.peer_finished {
            SessionState::Established
        } else {
            SessionState::KeysDerived
        };
        Ok(())
    }

    pub fn attest_reject(&mut self) -> Result<()> {
        self.close_with(CryptoError::AttestationReject.code());
        Err(CryptoError::AttestationReject)
    }

    pub fn set_chaff_every(&mut self, every: u64) {
        self.chaff_every = every;
        self.data_since_chaff = 0;
    }

    pub fn set_chaff_payload_size(&mut self, size: usize) -> Result<()> {
        if size > MAX_REAL_PER_FRAME {
            return Err(CryptoError::FrameTooLarge);
        }
        self.chaff_payload_size = size;
        Ok(())
    }

    pub fn seal_chaff(&mut self) -> Result<Vec<u8>> {
        if self.ck.is_none() {
            return Err(CryptoError::HandshakeState);
        }
        let mut payload = SecretVec::zeros(self.chaff_payload_size);
        fill_random(payload.as_mut_slice())?;
        let frame = self.seal_aead_inner(
            MSG_CHAFF,
            payload.as_slice(),
            FLAG_CHAFF,
            self.shaped_bucket_for(payload.len()),
        );
        payload.wipe();
        frame
    }

    pub fn take_pending_chaff(&mut self) -> Result<Option<Vec<u8>>> {
        if self.chaff_every == 0 || self.data_since_chaff < self.chaff_every || self.ck.is_none() {
            return Ok(None);
        }
        self.data_since_chaff = 0;
        Ok(Some(self.seal_chaff()?))
    }

    fn shaped_bucket_for(&self, len: usize) -> Option<usize> {
        if self.shaping_enabled && len <= SHAPED_REAL_CAP {
            Some(SHAPED_BUCKET_LEN)
        } else {
            None
        }
    }

    pub fn set_shaping(&mut self, tick_ms: u64) {
        self.shaping_tick_ms = tick_ms;
        self.shaping_enabled = tick_ms > 0;
        self.next_pump_at = if self.shaping_enabled {
            Some(Instant::now())
        } else {
            None
        };
    }

    pub fn shaping_enabled(&self) -> bool {
        self.shaping_enabled
    }

    pub fn shaping_tick_ms(&self) -> u64 {
        self.shaping_tick_ms
    }

    pub fn shaped_pending_count(&self) -> usize {
        self.shaped_pending.len()
    }

    pub fn queue_shaped(&mut self, msg_type: u8, payload: &[u8]) -> Result<()> {
        if self.state == SessionState::Closed {
            return Err(CryptoError::HandshakeState);
        }
        if !is_known_msg_type(msg_type) {
            return Err(CryptoError::UnknownMsgType);
        }
        if matches!(
            msg_type,
            MSG_HELLO_CLIENT
                | MSG_HELLO_SERVER
                | MSG_FINISHED_CLIENT
                | MSG_FINISHED_SERVER
                | MSG_COOKIE_REQUEST
                | MSG_COOKIE_REPLY
                | crate::frame::MSG_KEY_RELEASE
        ) {
            return Err(CryptoError::HandshakeState);
        }
        if !direction_allowed(msg_type, self.send_dir) {
            return Err(CryptoError::WrongDirection);
        }
        if self.state != SessionState::Established {
            return Err(CryptoError::HandshakeState);
        }
        if payload.len() <= SHAPED_REAL_CAP {
            self.shaped_pending.push_back(ShapedItem {
                msg_type,
                real: payload.to_vec(),
                extra_flags: 0,
            });
            return Ok(());
        }
        if !is_frag_type(msg_type) {
            return Err(CryptoError::FrameTooLarge);
        }
        let chunk_cap = SHAPED_REAL_CAP - FRAG_HEADER_LEN;
        let total = payload.len() as u64;
        let count = payload.len().div_ceil(chunk_cap) as u32;
        for i in 0..count {
            let offset = i as usize * chunk_cap;
            let end = ((i as usize) + 1) * chunk_cap;
            let end = end.min(payload.len());
            let mut real = Vec::with_capacity(FRAG_HEADER_LEN + (end - offset));
            real.extend_from_slice(&i.to_le_bytes());
            real.extend_from_slice(&count.to_le_bytes());
            real.extend_from_slice(&total.to_le_bytes());
            real.extend_from_slice(&(offset as u64).to_le_bytes());
            real.extend_from_slice(&payload[offset..end]);
            self.shaped_pending.push_back(ShapedItem {
                msg_type,
                real,
                extra_flags: FLAG_FRAGMENTED,
            });
        }
        Ok(())
    }

    fn emit_pump_frame(&mut self) -> Result<Vec<u8>> {
        if let Some(mut item) = self.shaped_pending.pop_front() {
            let frame = self.seal_aead_inner(
                item.msg_type,
                &item.real,
                item.extra_flags,
                Some(SHAPED_BUCKET_LEN),
            );
            wipe(&mut item.real);
            return frame;
        }
        self.seal_aead_inner(MSG_CHAFF, &[], FLAG_CHAFF, Some(SHAPED_BUCKET_LEN))
    }

    pub fn pump_tick(&mut self) -> Result<Option<Vec<u8>>> {
        if !self.shaping_enabled || self.ck.is_none() {
            return Ok(None);
        }
        if let Some(at) = self.next_pump_at
            && Instant::now() < at
        {
            return Ok(None);
        }
        self.next_pump_at = Some(Instant::now() + Duration::from_millis(self.shaping_tick_ms));
        Ok(Some(self.emit_pump_frame()?))
    }

    pub fn pump_tick_forced(&mut self) -> Result<Vec<u8>> {
        if self.ck.is_none() {
            return Err(CryptoError::HandshakeState);
        }
        self.emit_pump_frame()
    }

    pub fn seal_shaped(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > SHAPED_REAL_CAP {
            return Err(CryptoError::FrameTooLarge);
        }
        if self.state == SessionState::Closed {
            return Err(CryptoError::HandshakeState);
        }
        if !is_known_msg_type(msg_type) {
            return Err(CryptoError::UnknownMsgType);
        }
        if !direction_allowed(msg_type, self.send_dir) {
            return Err(CryptoError::WrongDirection);
        }
        if self.state != SessionState::Established {
            return Err(CryptoError::HandshakeState);
        }
        self.seal_aead_inner(msg_type, payload, 0, Some(SHAPED_BUCKET_LEN))
    }

    pub fn seal(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if self.state == SessionState::Closed {
            return Err(CryptoError::HandshakeState);
        }
        if !is_known_msg_type(msg_type) {
            return Err(CryptoError::UnknownMsgType);
        }
        if matches!(
            msg_type,
            MSG_HELLO_CLIENT
                | MSG_HELLO_SERVER
                | MSG_FINISHED_CLIENT
                | MSG_FINISHED_SERVER
                | MSG_COOKIE_REQUEST
                | MSG_COOKIE_REPLY
                | crate::frame::MSG_KEY_RELEASE
        ) {
            return Err(CryptoError::HandshakeState);
        }
        if !direction_allowed(msg_type, self.send_dir) {
            return Err(CryptoError::WrongDirection);
        }
        if msg_type == MSG_ATTESTATION_CHUNK {
            if self.job.mode != Mode::C || self.initiator || self.ck.is_none() || self.peer_finished
            {
                return Err(CryptoError::HandshakeState);
            }
        } else if self.state != SessionState::Established {
            return Err(CryptoError::HandshakeState);
        }
        if msg_type == MSG_CHAFF {
            if payload.len() > MAX_REAL_PER_FRAME {
                return Err(CryptoError::FrameTooLarge);
            }
            let frame = self.seal_aead_inner(
                msg_type,
                payload,
                FLAG_CHAFF,
                self.shaped_bucket_for(payload.len()),
            )?;
            return Ok(frame);
        }
        if is_frag_type(msg_type) && payload.len() > FRAG_CHUNK_DATA {
            return self.seal_fragmented(msg_type, payload);
        }
        if payload.len() > MAX_REAL_PER_FRAME {
            return Err(CryptoError::FrameTooLarge);
        }
        let frame =
            self.seal_aead_inner(msg_type, payload, 0, self.shaped_bucket_for(payload.len()))?;
        if msg_type != MSG_CHAFF {
            self.data_since_chaff = self.data_since_chaff.saturating_add(1);
        }
        Ok(frame)
    }

    fn seal_fragmented(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let total = payload.len() as u64;
        let count = payload.len().div_ceil(FRAG_CHUNK_DATA) as u32;
        let mut first = None;
        for i in 0..count {
            let offset = i as usize * FRAG_CHUNK_DATA;
            let end = ((i as usize) + 1) * FRAG_CHUNK_DATA;
            let end = end.min(payload.len());
            let mut real = Vec::with_capacity(FRAG_HEADER_LEN + (end - offset));
            real.extend_from_slice(&i.to_le_bytes());
            real.extend_from_slice(&count.to_le_bytes());
            real.extend_from_slice(&total.to_le_bytes());
            real.extend_from_slice(&(offset as u64).to_le_bytes());
            real.extend_from_slice(&payload[offset..end]);
            let frame = self.seal_aead_inner(msg_type, &real, FLAG_FRAGMENTED, None)?;
            if first.is_none() {
                first = Some(frame);
            } else {
                self.outgoing.push_back(frame);
            }
        }
        first.ok_or(CryptoError::internal("empty fragmentation"))
    }

    pub fn inbound(&mut self, bytes: &[u8]) -> Result<()> {
        if self.state == SessionState::Closed {
            return Err(CryptoError::HandshakeState);
        }
        self.inbound_buffer.extend_from_slice(bytes);
        loop {
            if self.inbound_buffer.len() < HEADER_LEN {
                return Ok(());
            }
            let header = match Header::from_bytes(&self.inbound_buffer[..HEADER_LEN]) {
                Ok(h) => h,
                Err(e) => {
                    self.close_with(e.code());
                    return Err(e);
                }
            };
            let total = header.total_len as usize;
            if self.inbound_buffer.len() < total {
                return Ok(());
            }
            let frame: Vec<u8> = self.inbound_buffer.drain(..total).collect();
            match self.process_frame(&frame, false) {
                Ok(_) => continue,
                Err(e) => {
                    self.close_with(e.code());
                    return Err(e);
                }
            }
        }
    }

    pub fn open(&mut self, frame: &[u8]) -> Result<(u8, Vec<u8>, bool)> {
        if self.state == SessionState::Closed {
            return Err(CryptoError::HandshakeState);
        }
        if frame.len() < HEADER_LEN {
            return Err(CryptoError::FrameTruncated);
        }
        let header = Header::from_bytes(&frame[..HEADER_LEN])?;
        if frame.len() < header.total_len as usize {
            return Err(CryptoError::FrameTruncated);
        }
        if frame.len() > header.total_len as usize {
            return Err(CryptoError::FrameTooLarge);
        }
        if header.flags & FLAG_HANDSHAKE_PLAIN != 0
            || matches!(
                header.msg_type,
                MSG_HELLO_CLIENT
                    | MSG_HELLO_SERVER
                    | MSG_COOKIE_REQUEST
                    | MSG_COOKIE_REPLY
                    | MSG_FINISHED_CLIENT
                    | MSG_FINISHED_SERVER
                    | MSG_ATTESTATION_CHUNK
            )
        {
            return Err(CryptoError::HandshakeState);
        }
        match self.process_frame(frame, true) {
            Ok(Some(received)) => Ok(received),
            Ok(None) => Err(CryptoError::FragInvalid),
            Err(e) => {
                self.close_with(e.code());
                Err(e)
            }
        }
    }

    pub fn next_inbound(&mut self) -> Option<(u8, Vec<u8>)> {
        self.inbound_app.pop_front()
    }

    pub fn next_inbound_handle(&mut self) -> Option<(u8, SecretVec)> {
        self.inbound_app
            .pop_front()
            .map(|(t, payload)| (t, SecretVec::from_vec(payload)))
    }

    pub fn seal_handle(&mut self, msg_type: u8, payload: &SecretVec) -> Result<Vec<u8>> {
        self.seal(msg_type, payload.as_slice())
    }

    fn check_seq_header(&mut self, header: &Header, is_aead: bool) -> Result<bool> {
        if header.epoch == self.recv_epoch {
            if header.seq != self.recv_seq {
                return Err(CryptoError::SeqMismatch);
            }
            return Ok(false);
        }
        if is_aead && header.epoch == self.recv_epoch + 1 && self.ck.is_some() {
            if header.seq != 0 {
                return Err(CryptoError::SeqMismatch);
            }
            self.advance_epoch()?;
            return Ok(true);
        }
        if header.epoch > self.recv_epoch + 1 {
            return Err(CryptoError::EpochSkip);
        }
        Err(CryptoError::SeqMismatch)
    }

    fn commit_seq(&mut self, header: &Header) {
        self.recv_seq = header.seq + 1;
    }

    fn decrypt_aead(&mut self, header: &Header, frame: &[u8]) -> Result<Vec<u8>> {
        let total = header.total_len as usize;
        if total < HEADER_LEN + 16 {
            return Err(CryptoError::FrameTruncated);
        }
        let bucket = total - HEADER_LEN - 32;
        if !bucket_valid(bucket) {
            return Err(CryptoError::BadPaddingLen);
        }
        if header.flags & FLAG_PADDED == 0 {
            return Err(CryptoError::BadPaddingLen);
        }
        let inner_key = self
            .recv_inner
            .as_ref()
            .ok_or(CryptoError::HandshakeState)?;
        let outer_key = self
            .recv_outer
            .as_ref()
            .ok_or(CryptoError::HandshakeState)?;
        let h_final = self.h_final.ok_or(CryptoError::HandshakeState)?;
        let mut aad = Vec::with_capacity(HEADER_LEN + 64);
        aad.extend_from_slice(&frame[..HEADER_LEN]);
        aad.extend_from_slice(&h_final);
        use aes_gcm_siv::aead::Aead as _;
        let mut nonce12_arr: aes_gcm_siv::Nonce = aes_gcm_siv::Nonce::default();
        nonce12_arr.copy_from_slice(&nonce12(header.dir, header.epoch, header.seq));
        let outer_cipher = aes_gcm_siv::Aes256GcmSiv::new_from_slice(outer_key.as_bytes())
            .map_err(|_| CryptoError::internal("invalid outer aead key"))?;
        let inner_ct = outer_cipher
            .decrypt(
                &nonce12_arr,
                Payload {
                    msg: &frame[HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadAuthFail)?;
        let mut nonce24_arr: XNonce = XNonce::default();
        nonce24_arr.copy_from_slice(&nonce24(header.dir, header.epoch, header.seq));
        let cipher = XChaCha20Poly1305::new_from_slice(inner_key.as_bytes())
            .map_err(|_| CryptoError::internal("invalid inner aead key"))?;
        let mut plain = cipher
            .decrypt(
                &nonce24_arr,
                Payload {
                    msg: &inner_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadAuthFail)?;
        if plain.len() != bucket || plain.len() < 4 {
            wipe(&mut plain);
            return Err(CryptoError::BadPaddingLen);
        }
        let real_len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
        if real_len > bucket - 4 {
            wipe(&mut plain);
            return Err(CryptoError::BadPaddingLen);
        }
        let real: Vec<u8> = plain[4..4 + real_len].to_vec();
        wipe(&mut plain);
        Ok(real)
    }

    fn note_frame_id(&mut self, header: &Header, is_chaff: bool) -> Result<()> {
        if is_chaff {
            return Ok(());
        }
        if !self.seen_frame_ids.insert(header.frame_id) {
            return Err(CryptoError::SeqMismatch);
        }
        Ok(())
    }

    fn process_frame(&mut self, frame: &[u8], direct: bool) -> Result<Option<(u8, Vec<u8>, bool)>> {
        let header = Header::from_bytes(&frame[..HEADER_LEN])?;
        let total = header.total_len as usize;
        if total > MAX_FRAME_LEN {
            return Err(CryptoError::FrameTooLarge);
        }
        if frame.len() < total {
            return Err(CryptoError::FrameTruncated);
        }
        if header.dir != self.recv_dir {
            return Err(CryptoError::WrongDirection);
        }
        if !is_known_msg_type(header.msg_type) {
            return Err(CryptoError::UnknownMsgType);
        }
        if !direction_allowed(header.msg_type, header.dir) {
            return Err(CryptoError::WrongDirection);
        }
        if header.flags & FLAG_HANDSHAKE_PLAIN == 0
            && (header.epoch == self.recv_epoch || header.epoch == self.recv_epoch + 1)
            && self.h_final.is_some()
        {
            let expected = self.handle_for_epoch(header.epoch)?;
            if !ct_eq(&header.job_id, &expected) {
                return Err(CryptoError::TranscriptMismatch);
            }
        }
        let is_plain = header.flags & FLAG_HANDSHAKE_PLAIN != 0;
        if is_plain {
            return self.process_handshake_plain(&header, frame);
        }
        if header.flags & FLAG_HANDSHAKE_PLAIN == 0
            && matches!(header.msg_type, MSG_HELLO_CLIENT | MSG_HELLO_SERVER)
        {
            return Err(CryptoError::HandshakeState);
        }
        if header.mode != self.job.mode {
            return Err(CryptoError::HandshakeState);
        }
        let is_chaff = header.msg_type == MSG_CHAFF;
        if is_chaff != (header.flags & FLAG_CHAFF != 0) {
            return Err(CryptoError::HandshakeState);
        }
        self.check_seq_header(&header, true)?;
        let real = self.decrypt_aead(&header, frame)?;
        self.note_frame_id(&header, is_chaff)?;
        self.commit_seq(&header);
        match header.msg_type {
            MSG_FINISHED_CLIENT | MSG_FINISHED_SERVER => {
                self.handle_finished(&header, &real)?;
                Ok(None)
            }
            MSG_ATTESTATION_CHUNK => {
                self.handle_attestation_chunk(&header, &real)?;
                Ok(None)
            }
            MSG_ERROR => {
                let payload: ErrorPayload = serde_json::from_slice(&real)
                    .map_err(|_| CryptoError::internal("invalid error payload"))?;
                let code = payload.code;
                let msg = payload.msg;
                self.close_with(code);
                Err(CryptoError::Provider { code, msg })
            }
            MSG_CLOSE => {
                self.close_with(0);
                Ok(None)
            }
            MSG_CHAFF => Ok(Some((header.msg_type, real, true))),
            MSG_KEY_RELEASE => {
                self.handle_key_release(&real)?;
                self.deliver(header.msg_type, real, direct)
            }
            MSG_JOB_MANIFEST => {
                if sha512(&real) != self.job.manifest_sha512 {
                    return Err(CryptoError::ManifestInvalid);
                }
                self.deliver(header.msg_type, real, direct)
            }
            _ => {
                if self.state != SessionState::Established {
                    return Err(CryptoError::HandshakeState);
                }
                if header.flags & FLAG_FRAGMENTED != 0 {
                    match self.handle_fragment(&header, &real)? {
                        Some(complete) => self.deliver(header.msg_type, complete, direct),
                        None => {
                            if direct {
                                Err(CryptoError::FragInvalid)
                            } else {
                                Ok(None)
                            }
                        }
                    }
                } else {
                    self.deliver(header.msg_type, real, direct)
                }
            }
        }
    }

    fn deliver(
        &mut self,
        msg_type: u8,
        payload: Vec<u8>,
        direct: bool,
    ) -> Result<Option<(u8, Vec<u8>, bool)>> {
        if direct {
            Ok(Some((msg_type, payload, false)))
        } else {
            self.inbound_app.push_back((msg_type, payload));
            Ok(None)
        }
    }

    fn handle_fragment(&mut self, header: &Header, real: &[u8]) -> Result<Option<Vec<u8>>> {
        if real.len() < FRAG_HEADER_LEN {
            return Err(CryptoError::FragInvalid);
        }
        let index = u32::from_le_bytes(real[0..4].try_into().unwrap());
        let count = u32::from_le_bytes(real[4..8].try_into().unwrap());
        let total_len = u64::from_le_bytes(real[8..16].try_into().unwrap());
        let offset = u64::from_le_bytes(real[16..24].try_into().unwrap());
        let chunk = &real[FRAG_HEADER_LEN..];
        if count == 0 || index >= count || total_len == 0 || total_len > 1_073_741_824 {
            return Err(CryptoError::FragInvalid);
        }
        if chunk.is_empty() {
            return Err(CryptoError::FragInvalid);
        }
        let expected_offset = match &self.reassembly {
            Some(r) => r.buf.len() as u64,
            None => 0,
        };
        if offset != expected_offset {
            return Err(CryptoError::FragInvalid);
        }
        if let Some(r) = &self.reassembly {
            if r.msg_type != header.msg_type || r.frag_count != count || r.total_len != total_len {
                return Err(CryptoError::FragInvalid);
            }
            if r.next_index != index {
                return Err(CryptoError::FragInvalid);
            }
        } else if index != 0 {
            return Err(CryptoError::FragInvalid);
        }
        let r = self.reassembly.get_or_insert(Reassembly {
            msg_type: header.msg_type,
            frag_count: count,
            total_len,
            next_index: 0,
            buf: Vec::new(),
        });
        r.buf.extend_from_slice(chunk);
        r.next_index += 1;
        if r.buf.len() as u64 > r.total_len {
            return Err(CryptoError::FragInvalid);
        }
        if r.next_index == r.frag_count {
            let done = self.reassembly.take().unwrap();
            if done.buf.len() as u64 != done.total_len {
                return Err(CryptoError::FragInvalid);
            }
            Ok(Some(done.buf))
        } else {
            Ok(None)
        }
    }

    fn handle_finished(&mut self, header: &Header, real: &[u8]) -> Result<()> {
        let expected_type = if self.initiator {
            MSG_FINISHED_SERVER
        } else {
            MSG_FINISHED_CLIENT
        };
        if header.msg_type != expected_type {
            return Err(CryptoError::HandshakeState);
        }
        if self.ck.is_none() || self.h_final.is_none() {
            return Err(CryptoError::HandshakeState);
        }
        let payload: FinishedPayload =
            serde_json::from_slice(real).map_err(|_| CryptoError::TranscriptMismatch)?;
        if payload.v != 1 || payload.role != self.peer_role_name {
            return Err(CryptoError::TranscriptMismatch);
        }
        let transcript = crate::config::hex_decode(&payload.transcript_sha512, 64)
            .map_err(|_| CryptoError::TranscriptMismatch)?;
        let h_final = self.h_final.unwrap();
        if !ct_eq(&transcript, &h_final) {
            return Err(CryptoError::TranscriptMismatch);
        }
        let sig = crate::config::hex_decode(&payload.sig, 4627)
            .map_err(|_| CryptoError::MldsaVerifyFail)?;
        let label: &[u8] = if self.initiator {
            b"ZEONP1 finished-worker"
        } else {
            b"ZEONP1 finished-client"
        };
        let mut sig_msg = lp_field(label);
        sig_msg.extend_from_slice(&h_final);
        crate::identity::mldsa_verify(&self.config.peer.mldsa87_pk, &sig_msg, &sig)?;
        let sig_slh = crate::config::hex_decode(&payload.sig_slh, SLH_SIG_LEN)
            .map_err(|_| CryptoError::SlhVerifyFail)?;
        let slh_label: &[u8] = if self.initiator {
            b"ZEONP1 finished-worker-slh"
        } else {
            b"ZEONP1 finished-client-slh"
        };
        let mut slh_msg = lp_field(slh_label);
        slh_msg.extend_from_slice(&h_final);
        if self.config.peer.slh_dsa_pk.len() != SLH_PK_LEN {
            return Err(CryptoError::SlhVerifyFail);
        }
        slh_verify(&self.config.peer.slh_dsa_pk, &slh_msg, &sig_slh)?;
        self.peer_finished = true;
        if self.own_finished_sent {
            self.state = SessionState::Established;
        }
        Ok(())
    }

    fn handle_attestation_chunk(&mut self, header: &Header, real: &[u8]) -> Result<()> {
        if !self.initiator || self.job.mode != Mode::C || self.state != SessionState::AttestWait {
            return Err(CryptoError::HandshakeState);
        }
        let payload = if header.flags & FLAG_FRAGMENTED != 0 {
            match self.handle_fragment(header, real)? {
                Some(complete) => complete,
                None => return Ok(()),
            }
        } else {
            real.to_vec()
        };
        if self.attest_evidence.len() + payload.len() > MAX_EVIDENCE_BYTES {
            return Err(CryptoError::AttestationReject);
        }
        let mut merged = SecretVec::zeros(self.attest_evidence.len() + payload.len());
        merged.as_mut_slice()[..self.attest_evidence.len()]
            .copy_from_slice(self.attest_evidence.as_slice());
        merged.as_mut_slice()[self.attest_evidence.len()..].copy_from_slice(&payload);
        self.attest_evidence = merged;
        if let Some(expected) = self.attest_expected
            && ct_eq(&sha512(self.attest_evidence.as_slice()), &expected)
        {
            self.attest_complete = true;
        }
        Ok(())
    }

    fn process_handshake_plain(
        &mut self,
        header: &Header,
        frame: &[u8],
    ) -> Result<Option<(u8, Vec<u8>, bool)>> {
        if header.flags != FLAG_HANDSHAKE_PLAIN {
            return Err(CryptoError::HandshakeState);
        }
        if header.mode != Mode::None || header.epoch != 0 {
            return Err(CryptoError::HandshakeState);
        }
        if !ct_eq(&header.job_id, &self.hs_handle) {
            return Err(CryptoError::TranscriptMismatch);
        }
        self.check_seq_header(header, false)?;
        let payload = &frame[HEADER_LEN..header.total_len as usize];
        if payload.len() > MAX_HS_PAYLOAD {
            return Err(CryptoError::FrameTooLarge);
        }
        match header.msg_type {
            MSG_COOKIE_REQUEST => {
                if self.initiator || self.state != SessionState::Init {
                    return Err(CryptoError::HandshakeState);
                }
                self.handle_cookie_request(payload)?;
            }
            MSG_COOKIE_REPLY => {
                if !self.initiator || self.state != SessionState::CookieSent {
                    return Err(CryptoError::HandshakeState);
                }
                self.handle_cookie_reply(payload)?;
            }
            MSG_HELLO_CLIENT => {
                if self.initiator || self.state != SessionState::Init {
                    return Err(CryptoError::HandshakeState);
                }
                self.handle_hello_client(payload)?;
            }
            MSG_HELLO_SERVER => {
                if !self.initiator || self.state != SessionState::HelloSent {
                    return Err(CryptoError::HandshakeState);
                }
                self.handle_hello_server(payload)?;
            }
            _ => return Err(CryptoError::HandshakeState),
        }
        self.commit_seq(header);
        Ok(None)
    }

    fn handle_cookie_request(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != COOKIE_REQUEST_LEN {
            return Err(CryptoError::HandshakeState);
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(payload);
        let bucket = Self::cookie_bucket_now();
        let tag = self.cookie_tag(&nonce, bucket);
        let mut reply = Vec::with_capacity(COOKIE_REPLY_LEN);
        reply.extend_from_slice(&nonce);
        reply.extend_from_slice(&bucket.to_be_bytes());
        reply.extend_from_slice(&tag);
        let frame = self.hs_frame(MSG_COOKIE_REPLY, &reply)?;
        self.outgoing.push_back(frame);
        Ok(())
    }

    fn handle_cookie_reply(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != COOKIE_REPLY_LEN {
            return Err(CryptoError::CookieInvalid);
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&payload[0..32]);
        if !ct_eq(&nonce, &self.cookie_nonce) {
            return Err(CryptoError::CookieInvalid);
        }
        let bucket = u64::from_be_bytes(payload[32..40].try_into().unwrap());
        self.cookie_bucket = bucket;
        self.cookie_tag.copy_from_slice(&payload[40..72]);
        self.build_client_hello()?;
        self.state = SessionState::HelloSent;
        Ok(())
    }

    fn handle_hello_client(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != HELLO_CLIENT_LEN {
            return Err(CryptoError::HandshakeState);
        }
        let client_eph_pk: [u8; 32] = payload[0..32].try_into().unwrap();
        let client_eph_ek = &payload[32..32 + MLKEM_EK_LEN];
        let foff = 32 + MLKEM_EK_LEN;
        let client_frodo_pk = &payload[foff..foff + FRODO_PK_LEN];
        let noff = foff + FRODO_PK_LEN;
        let mut client_nonce = [0u8; 32];
        client_nonce.copy_from_slice(&payload[noff..noff + 32]);
        let coff = noff + 32;
        let cookie_bucket = u64::from_be_bytes(payload[coff..coff + 8].try_into().unwrap());
        let cookie_tag_claimed = &payload[coff + 8..coff + 40];
        let off = coff + 40;
        let client_static: [u8; 32] = payload[off..off + 32].try_into().unwrap();
        let worker_expected: [u8; 32] = payload[off + 32..off + 64].try_into().unwrap();
        let prologue_claimed = &payload[off + 64..off + 128];
        if !ct_eq(&worker_expected, &self.config.identity.x_pk) {
            return Err(CryptoError::PinMismatch);
        }
        if !ct_eq(&client_static, &self.config.peer.x25519_static_pk) {
            return Err(CryptoError::PinMismatch);
        }
        let prologue = self.prologue_hash_for_peer();
        if !ct_eq(prologue_claimed, &prologue) {
            return Err(CryptoError::PinMismatch);
        }
        let now_bucket = Self::cookie_bucket_now();
        if cookie_bucket != now_bucket && cookie_bucket + 1 != now_bucket {
            return Err(CryptoError::CookieInvalid);
        }
        let expected_tag = self.cookie_tag(&client_nonce, cookie_bucket);
        if !ct_eq(cookie_tag_claimed, &expected_tag) {
            return Err(CryptoError::CookieInvalid);
        }
        self.client_hello_payload = payload.to_vec();

        let mut eph_x = Key32::random()?;
        let eph_pk = x25519_public(eph_x.as_bytes());
        let (mlkem_ct, ss_kem) = encapsulate_to(client_eph_ek)?;
        let (frodo_ct, ss_frodo) = frodo_encapsulate(client_frodo_pk)?;
        let mut server_nonce = [0u8; 32];
        fill_random(&mut server_nonce)?;
        if self.job.mode == Mode::C {
            use hpke::Kem as _;
            use hpke::Serializable as _;
            let (sk, pk) = hpke::kem::X25519HkdfSha256::gen_keypair();
            self.tee_hpke_sk = Some(SecretVec::from_vec(sk.to_bytes().to_vec()));
            self.tee_hpke_pk.copy_from_slice(pk.to_bytes().as_slice());
        }
        let mut server_hello = Vec::with_capacity(HELLO_SERVER_WITHOUT_SIG);
        server_hello.extend_from_slice(&eph_pk);
        server_hello.extend_from_slice(&mlkem_ct);
        server_hello.extend_from_slice(&frodo_ct);
        server_hello.extend_from_slice(&server_nonce);
        server_hello.extend_from_slice(&self.config.identity.x_pk);
        server_hello.extend_from_slice(&self.config.own_provider_manifest_sha512);
        if self.job.mode == Mode::C && !self.attest_evidence.is_empty() {
            server_hello.extend_from_slice(&sha512(self.attest_evidence.as_slice()));
        } else {
            server_hello.extend_from_slice(&[0u8; 64]);
        }
        server_hello.push(match self.job.mode {
            Mode::C => 1u8,
            _ => 0u8,
        });
        server_hello.extend_from_slice(&[0u8; 3]);
        server_hello.extend_from_slice(&self.tee_hpke_pk);
        debug_assert_eq!(server_hello.len(), HELLO_SERVER_WITHOUT_SIG);
        let h_pre = dual_hash(&[&prologue, payload, &server_hello]);
        let mut sig_msg = lp_field(b"ZEONP1 server-hello");
        sig_msg.extend_from_slice(&h_pre);
        let sig = self.config.identity.sign(&sig_msg)?;
        let mut slh_msg = lp_field(b"ZEONP1 server-hello-slh");
        slh_msg.extend_from_slice(&h_pre);
        let sig_slh = self.config.identity.sign_slh(&slh_msg)?;
        let x_static = self.config.identity.x_seed_array();
        let dh_ee = x25519_shared(eph_x.as_bytes(), &client_eph_pk);
        let dh_se = x25519_shared(eph_x.as_bytes(), &client_static);
        let dh_es = x25519_shared(&x_static, &client_eph_pk);
        let dh_ss = x25519_shared(&x_static, &client_static);
        eph_x.wipe();
        let mut ikm = SecretVec::zeros(192);
        let parts = [ss_kem, ss_frodo, dh_ee?, dh_se?, dh_es?, dh_ss?];
        for (i, part) in parts.iter().enumerate() {
            ikm.as_mut_slice()[i * 32..i * 32 + 32].copy_from_slice(part.as_slice());
        }
        self.install_keys(&ikm, &h_pre, &sig, &sig_slh)?;
        ikm.wipe();
        let mut full = server_hello;
        full.extend_from_slice(&sig);
        full.extend_from_slice(&sig_slh);
        let frame = self.hs_frame(MSG_HELLO_SERVER, &full)?;
        self.outgoing.push_back(frame);
        self.build_finished_frame()?;
        if self.job.mode == Mode::C && !self.attest_evidence.is_empty() {
            let evidence = self.attest_evidence.as_slice().to_vec();
            for chunk in evidence.chunks(MAX_REAL_PER_FRAME) {
                let frame = self.seal_aead_inner(MSG_ATTESTATION_CHUNK, chunk, 0, None)?;
                self.outgoing.push_back(frame);
            }
        }
        self.state = SessionState::KeysDerived;
        Ok(())
    }

    fn handle_hello_server(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() != HELLO_SERVER_LEN {
            return Err(CryptoError::HandshakeState);
        }
        let server_eph_pk: [u8; 32] = payload[0..32].try_into().unwrap();
        let mlkem_ct = &payload[32..32 + MLKEM_CT_LEN];
        let foff = 32 + MLKEM_CT_LEN;
        let frodo_ct = &payload[foff..foff + FRODO_CT_LEN];
        let off = foff + FRODO_CT_LEN + 32;
        let server_static: [u8; 32] = payload[off..off + 32].try_into().unwrap();
        let provider_manifest: [u8; 64] = payload[off + 32..off + 96].try_into().unwrap();
        let attest_hash: [u8; 64] = payload[off + 96..off + 160].try_into().unwrap();
        let format = payload[off + 160];
        let reserved = &payload[off + 161..off + 164];
        let tee_pk: [u8; 32] = payload[off + 164..off + 196].try_into().unwrap();
        let sig = &payload[HELLO_SERVER_MLDSA_OFF..HELLO_SERVER_SLH_OFF];
        let sig_slh = &payload[HELLO_SERVER_SLH_OFF..];
        if !ct_eq(&server_static, &self.config.peer.x25519_static_pk) {
            return Err(CryptoError::PinMismatch);
        }
        if !ct_eq(
            &provider_manifest,
            &self.config.peer.provider_manifest_sha512,
        ) {
            return Err(CryptoError::PinMismatch);
        }
        if reserved != [0u8; 3] {
            return Err(CryptoError::PinMismatch);
        }
        match self.job.mode {
            Mode::C => {
                if format != 1 && format != 2 {
                    return Err(CryptoError::PinMismatch);
                }
                if attest_hash == [0u8; 64] {
                    return Err(CryptoError::PinMismatch);
                }
                if tee_pk == [0u8; 32] {
                    return Err(CryptoError::PinMismatch);
                }
                self.tee_hpke_pk = tee_pk;
                self.attest_expected = Some(attest_hash);
            }
            _ => {
                if format != 0 || attest_hash != [0u8; 64] {
                    return Err(CryptoError::PinMismatch);
                }
                if tee_pk != [0u8; 32] {
                    return Err(CryptoError::PinMismatch);
                }
            }
        }
        let prologue = self.prologue_hash_for_peer();
        let h_pre = dual_hash(&[
            &prologue,
            &self.client_hello_payload,
            &payload[..HELLO_SERVER_WITHOUT_SIG],
        ]);
        let mut sig_msg = lp_field(b"ZEONP1 server-hello");
        sig_msg.extend_from_slice(&h_pre);
        crate::identity::mldsa_verify(&self.config.peer.mldsa87_pk, &sig_msg, sig)?;
        let mut slh_msg = lp_field(b"ZEONP1 server-hello-slh");
        slh_msg.extend_from_slice(&h_pre);
        if self.config.peer.slh_dsa_pk.len() != SLH_PK_LEN {
            return Err(CryptoError::SlhVerifyFail);
        }
        slh_verify(&self.config.peer.slh_dsa_pk, &slh_msg, sig_slh)?;

        let dk = self
            .eph_mlkem_dk
            .take()
            .ok_or(CryptoError::HandshakeState)?;
        let ss_kem = decapsulate(&dk, mlkem_ct);
        drop(dk);
        if let Some(mut seed) = self.eph_mlkem_seed.take() {
            seed.wipe();
        }
        let ss_kem = ss_kem?;
        let frodo_sk = self
            .eph_frodo_sk
            .take()
            .ok_or(CryptoError::HandshakeState)?;
        let ss_frodo = frodo_decapsulate(frodo_sk.as_slice(), frodo_ct)?;
        let mut eph_x = self.eph_x.take().ok_or(CryptoError::HandshakeState)?;
        let x_static = self.config.identity.x_seed_array();
        let dh_ee = x25519_shared(eph_x.as_bytes(), &server_eph_pk);
        let dh_se = x25519_shared(&x_static, &server_eph_pk);
        let dh_es = x25519_shared(eph_x.as_bytes(), &self.config.peer.x25519_static_pk);
        let dh_ss = x25519_shared(&x_static, &self.config.peer.x25519_static_pk);
        eph_x.wipe();
        let mut ikm = SecretVec::zeros(192);
        let parts = [ss_kem, ss_frodo, dh_ee?, dh_se?, dh_es?, dh_ss?];
        for (i, part) in parts.iter().enumerate() {
            ikm.as_mut_slice()[i * 32..i * 32 + 32].copy_from_slice(part.as_slice());
        }
        self.install_keys(&ikm, &h_pre, sig, sig_slh)?;
        ikm.wipe();
        if self.job.mode == Mode::C {
            self.state = SessionState::AttestWait;
        } else {
            self.build_finished_frame()?;
            self.state = SessionState::KeysDerived;
        }
        Ok(())
    }

    pub fn close(&mut self) {
        self.close_with(0);
    }

    fn close_with(&mut self, code: u32) {
        if self.state != SessionState::Closed {
            self.close_code = code;
        }
        self.state = SessionState::Closed;
        self.wipe_secrets();
        self.inbound_buffer.clear();
        self.outgoing.clear();
        for (_, mut payload) in self.inbound_app.drain(..) {
            wipe(&mut payload);
        }
        self.seen_frame_ids.clear();
    }

    fn wipe_secrets(&mut self) {
        if let Some(mut ck) = self.ck.take() {
            ck.wipe();
        }
        if let Some(mut k) = self.send_inner.take() {
            k.wipe();
        }
        if let Some(mut k) = self.send_outer.take() {
            k.wipe();
        }
        if let Some(mut k) = self.recv_inner.take() {
            k.wipe();
        }
        if let Some(mut k) = self.recv_outer.take() {
            k.wipe();
        }
        if let Some(mut k) = self.eph_x.take() {
            k.wipe();
        }
        if let Some(mut s) = self.eph_mlkem_seed.take() {
            s.wipe();
        }
        if let Some(mut s) = self.eph_frodo_sk.take() {
            s.wipe();
        }
        if let Some(mut s) = self.tee_hpke_sk.take() {
            s.wipe();
        }
        if let Some(mut k) = self.job_key.take() {
            k.wipe();
        }
        self.eph_mlkem_dk = None;
        self.attest_evidence.wipe();
        self.reassembly = None;
        for mut item in self.shaped_pending.drain(..) {
            wipe(&mut item.real);
        }
    }

    pub fn close_code(&self) -> u32 {
        self.close_code
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerConfig, hex_decode};
    use crate::frame::Channel;
    use crate::identity::IdentitySecrets;

    pub(crate) fn test_config(role: NodeRole, peer_role: NodeRole, peer_id: &str) -> NodeConfig {
        let identity = IdentitySecrets::generate().unwrap();
        NodeConfig {
            role,
            node_id: if role == NodeRole::Client {
                "client-1".to_string()
            } else if role == NodeRole::Worker {
                "worker-1".to_string()
            } else if role == NodeRole::Server0 {
                "server-0".to_string()
            } else {
                "server-1".to_string()
            },
            identity,
            peer: PeerConfig {
                peer_id: peer_id.to_string(),
                role: peer_role,
                x25519_static_pk: [0u8; 32],
                mldsa87_pk: Vec::new(),
                slh_dsa_pk: Vec::new(),
                provider_manifest_sha512: [7u8; 64],
                tee_policy_sha512: None,
                allowed_modes: vec![Mode::A, Mode::B, Mode::C, Mode::Haystack, Mode::B3],
            },
            own_provider_manifest_sha512: [7u8; 64],
            own_tee_policy_sha512: None,
        }
    }

    pub(crate) fn pin_pair(a: &mut NodeConfig, b: &mut NodeConfig) {
        a.peer.x25519_static_pk = b.identity.x_pk;
        a.peer.mldsa87_pk = b.identity.mldsa_pk.clone();
        a.peer.slh_dsa_pk = b.identity.slh_pk.clone();
        b.peer.x25519_static_pk = a.identity.x_pk;
        b.peer.mldsa87_pk = a.identity.mldsa_pk.clone();
        b.peer.slh_dsa_pk = a.identity.slh_pk.clone();
    }

    pub(crate) fn test_job(mode: Mode) -> JobContext {
        JobContext {
            job_id: [42u8; 16],
            mode,
            manifest_sha512: [9u8; 64],
            role_override: None,
            channel_override: None,
            provider_a: None,
            provider_b: None,
        }
    }

    pub(crate) fn pair(mode: Mode, channel: Channel) -> (NodeConfig, NodeConfig, JobContext) {
        let (ra, rb) = match channel {
            Channel::ClientWorker => (NodeRole::Client, NodeRole::Worker),
            Channel::ServerServer => (NodeRole::Server0, NodeRole::Server1),
        };
        let mut a = test_config(ra, rb, "peer-b");
        let mut b = test_config(rb, ra, "peer-a");
        if mode == Mode::C {
            a.peer.tee_policy_sha512 = Some([3u8; 64]);
            b.own_tee_policy_sha512 = Some([3u8; 64]);
        }
        a.peer.peer_id = b.node_id.clone();
        b.peer.peer_id = a.node_id.clone();
        pin_pair(&mut a, &mut b);
        (a, b, test_job(mode))
    }

    pub(crate) fn establish(mode: Mode, channel: Channel) -> (Session, Session) {
        let (ca, cb, job) = pair(mode, channel);
        let mut sa = Session::new(ca, job.clone(), channel).unwrap();
        let mut sb = Session::new(cb, job, channel).unwrap();
        if mode == Mode::C {
            sb.set_attestation_evidence(b"evidence-bytes");
        }
        for _ in 0..64 {
            let mut progressed = false;
            while let Some(f) = sa.next_outgoing() {
                let _ = &f;
                sb.inbound(&f).unwrap();
                progressed = true;
            }
            while let Some(f) = sb.next_outgoing() {
                sa.inbound(&f).unwrap();
                progressed = true;
            }
            if mode == Mode::C
                && sa.state() == SessionState::AttestWait
                && let Some(ev) = sa.pending_attestation()
            {
                let hex = hex_encode(&sha512(&ev));
                sa.attest_ok(&hex).unwrap();
                progressed = true;
            }
            if sa.state() == SessionState::Established && sb.state() == SessionState::Established {
                break;
            }
            if !progressed {
                break;
            }
        }
        assert_eq!(sa.state(), SessionState::Established, "client established");
        assert_eq!(sb.state(), SessionState::Established, "server established");
        (sa, sb)
    }

    #[test]
    fn mode_a_handshake_and_data() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        let f = a.seal(0x12, b"tensor").unwrap();
        assert_eq!(b.open(&f).unwrap().1, b"tensor");
    }

    #[test]
    fn mode_a_manifest_hash_checked() {
        let (ca, cb, job) = pair(Mode::A, Channel::ClientWorker);
        let manifest = br#"{"protocol":"ZEONP1/1"}"#;
        let mut job2 = job.clone();
        job2.manifest_sha512 = sha512(manifest);
        let mut sa = Session::new(ca, job2.clone(), Channel::ClientWorker).unwrap();
        let mut sb = Session::new(cb, job2, Channel::ClientWorker).unwrap();
        for _ in 0..64 {
            let mut progressed = false;
            while let Some(f) = sa.next_outgoing() {
                sb.inbound(&f).unwrap();
                progressed = true;
            }
            while let Some(f) = sb.next_outgoing() {
                sa.inbound(&f).unwrap();
                progressed = true;
            }
            if sa.state() == SessionState::Established && sb.state() == SessionState::Established {
                break;
            }
            if !progressed {
                break;
            }
        }
        assert_eq!(sa.state(), SessionState::Established);
        assert_eq!(sb.state(), SessionState::Established);
        let f = sa.seal(MSG_JOB_MANIFEST, manifest).unwrap();
        sb.inbound(&f).unwrap();
        let (t, payload) = sb.next_inbound().unwrap();
        assert_eq!(t, MSG_JOB_MANIFEST);
        assert_eq!(payload.as_slice(), manifest.as_slice());
        let f = sa.seal(0x12, b"tensor-bytes").unwrap();
        assert_eq!(sb.open(&f).unwrap().1, b"tensor-bytes");
        let g = sb.seal(0x50, b"result-bytes").unwrap();
        assert_eq!(sa.open(&g).unwrap().1, b"result-bytes");
    }

    #[test]
    fn mode_c_attestation_gate() {
        let (mut a, mut b) = establish(Mode::C, Channel::ClientWorker);
        let f = a.seal(0x12, b"mode-c-tensor").unwrap();
        assert_eq!(b.open(&f).unwrap().1, b"mode-c-tensor");
    }

    #[test]
    fn server_server_mode_b() {
        let (mut a, mut b) = establish(Mode::B, Channel::ServerServer);
        let f = a.seal(0x40, b"share0").unwrap();
        assert_eq!(b.open(&f).unwrap().1, b"share0");
    }

    #[test]
    fn tampered_hello_rejected() {
        fn hello_client_frame(sa: &mut Session, sb: &mut Session) -> Vec<u8> {
            let cookie = sa.next_outgoing().unwrap();
            sb.inbound(&cookie).unwrap();
            let reply = sb.next_outgoing().unwrap();
            sa.inbound(&reply).unwrap();
            sa.next_outgoing().unwrap()
        }
        let (ca, cb, job) = pair(Mode::A, Channel::ClientWorker);
        let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
        let mut sb = Session::new(cb, job.clone(), Channel::ClientWorker).unwrap();
        let mut hello = hello_client_frame(&mut sa, &mut sb);
        let last = hello.len() - 1;
        hello[last] ^= 1;
        assert!(sb.inbound(&hello).is_err());

        let (ca, cb, job) = pair(Mode::A, Channel::ClientWorker);
        let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
        let mut sb = Session::new(cb, job, Channel::ClientWorker).unwrap();
        let mut hello = hello_client_frame(&mut sa, &mut sb);
        hello[200] ^= 1;
        sb.inbound(&hello).unwrap();
        let mut rejected = false;
        while let Some(f) = sb.next_outgoing() {
            if sa.inbound(&f).is_err() {
                rejected = true;
                break;
            }
        }
        assert!(
            rejected || sa.state() == SessionState::Closed || sb.state() == SessionState::Closed
        );
    }

    #[test]
    fn replay_rejected() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        let f = a.seal(0x12, b"once").unwrap();
        b.inbound(&f).unwrap();
        assert!(b.inbound(&f).is_err());
    }

    #[test]
    fn fragmentation_roundtrip() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        let payload = vec![0x5Au8; MAX_REAL_PER_FRAME + 100_000];
        let first = a.seal(0x12, &payload).unwrap();
        b.inbound(&first).unwrap();
        assert!(b.next_inbound().is_none());
        let second = a.next_outgoing().expect("second fragment queued");
        b.inbound(&second).unwrap();
        let (t, got) = b.next_inbound().unwrap();
        assert_eq!(t, 0x12);
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
    }

    #[test]
    fn chaff_consumes_sequence() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        a.set_chaff_every(1);
        let f = a.seal(0x12, b"real").unwrap();
        b.inbound(&f).unwrap();
        let chaff = a.take_pending_chaff().unwrap().unwrap();
        b.inbound(&chaff).unwrap();
        let f2 = a.seal(0x12, b"real2").unwrap();
        b.inbound(&f2).unwrap();
        let got: Vec<_> = b.inbound_app.iter().map(|(_, p)| p.clone()).collect();
        assert_eq!(got, vec![b"real".to_vec(), b"real2".to_vec()]);
    }

    #[test]
    fn frag_invalid_rejected() {
        let (mut a, _b) = establish(Mode::A, Channel::ClientWorker);
        let header = Header {
            msg_type: 0x12,
            flags: FLAG_FRAGMENTED | FLAG_PADDED,
            mode: Mode::A,
            total_len: 336,
            job_id: a.job.job_id,
            frame_id: [3u8; 16],
            seq: 99,
            epoch: 0,
            dir: 1,
        };
        let mut real = Vec::new();
        real.extend_from_slice(&7u32.to_le_bytes());
        real.extend_from_slice(&9u32.to_le_bytes());
        real.extend_from_slice(&100u64.to_le_bytes());
        real.extend_from_slice(&0u64.to_le_bytes());
        real.extend_from_slice(b"chunk");
        assert!(matches!(
            a.handle_fragment(&header, &real),
            Err(CryptoError::FragInvalid)
        ));
    }

    #[test]
    fn export_key_stable_and_state_names() {
        let (a, b) = establish(Mode::A, Channel::ClientWorker);
        assert_eq!(
            a.export_key(b"label").unwrap(),
            b.export_key(b"label").unwrap()
        );
        assert_eq!(a.state_name(), "ESTABLISHED");
        assert_eq!(hex_decode("00", 1).unwrap(), vec![0u8]);
    }

    #[test]
    fn shaped_pump_fixed_sizes_and_chaff_fill() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        a.set_shaping(1);
        assert!(a.shaping_enabled());
        assert_eq!(a.shaping_tick_ms(), 1);
        a.queue_shaped(0x12, b"shaped-data").unwrap();
        let mut sizes = Vec::new();
        let mut frames = Vec::new();
        for _ in 0..4 {
            let frame = a.pump_tick_forced().unwrap();
            sizes.push(frame.len());
            frames.push(frame);
        }
        assert!(sizes.iter().all(|s| *s == crate::frame::SHAPED_WIRE_LEN));
        for frame in &frames {
            b.inbound(frame).unwrap();
        }
        let mut got = Vec::new();
        while let Some((t, payload)) = b.next_inbound() {
            got.push((t, payload));
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, 0x12);
        assert_eq!(got[0].1.as_slice(), b"shaped-data".as_slice());
        std::thread::sleep(Duration::from_millis(2));
        let ticked = a.pump_tick().unwrap().expect("pump tick due");
        assert_eq!(ticked.len(), crate::frame::SHAPED_WIRE_LEN);
        assert!(a.pump_tick().unwrap().is_none());
        let sealed = a.seal_shaped(0x12, b"direct").unwrap();
        assert_eq!(sealed.len(), crate::frame::SHAPED_WIRE_LEN);
        assert!(
            a.seal_shaped(0x12, &vec![0u8; SHAPED_REAL_CAP + 1])
                .is_err()
        );
    }

    #[test]
    fn shaped_pump_fragmented_payload_reassembles() {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        a.set_shaping(1);
        let payload = vec![0xABu8; SHAPED_REAL_CAP + 5000];
        a.queue_shaped(0x12, &payload).unwrap();
        assert_eq!(a.shaped_pending_count(), 2);
        for _ in 0..2 {
            let frame = a.pump_tick_forced().unwrap();
            assert_eq!(frame.len(), crate::frame::SHAPED_WIRE_LEN);
            b.inbound(&frame).unwrap();
        }
        let (t, got) = b.next_inbound().unwrap();
        assert_eq!(t, 0x12);
        assert_eq!(got, payload);
        let chaff = a.pump_tick_forced().unwrap();
        b.inbound(&chaff).unwrap();
        assert!(b.next_inbound().is_none());
    }

    #[test]
    fn haystack_mode_handshake_and_data() {
        assert_eq!(Mode::from_name("HAYSTACK").unwrap(), Mode::Haystack);
        assert_eq!(Mode::Haystack.byte(), 3);
        assert_eq!(Mode::from_byte(3).unwrap(), Mode::Haystack);
        let (mut a, mut b) = establish(Mode::Haystack, Channel::ClientWorker);
        let f = a.seal(crate::frame::MSG_HAYSTACK_BATCH, b"batch").unwrap();
        b.inbound(&f).unwrap();
        let (t, payload) = b.next_inbound().unwrap();
        assert_eq!(t, crate::frame::MSG_HAYSTACK_BATCH);
        assert_eq!(payload.as_slice(), b"batch".as_slice());
        let g = b
            .seal(crate::frame::MSG_HAYSTACK_RESULT, b"result")
            .unwrap();
        a.inbound(&g).unwrap();
        let (t2, payload2) = a.next_inbound().unwrap();
        assert_eq!(t2, crate::frame::MSG_HAYSTACK_RESULT);
        assert_eq!(payload2.as_slice(), b"result".as_slice());
    }

    #[test]
    fn mode_b3_both_channels() {
        assert_eq!(Mode::from_name("MODE_B3").unwrap(), Mode::B3);
        assert_eq!(Mode::from_name("B3").unwrap(), Mode::B3);
        assert_eq!(Mode::B3.byte(), 4);
        let (ca, cb, job) = pair(Mode::B3, Channel::ClientWorker);
        let mut ca = ca;
        let mut cb = cb;
        ca.peer.role = NodeRole::Server1;
        cb.role = NodeRole::Server1;
        let mut job_b = job.clone();
        job_b.role_override = Some(NodeRole::Server1);
        let mut a = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
        let mut b = Session::new(cb, job_b, Channel::ClientWorker).unwrap();
        for _ in 0..64 {
            let mut progressed = false;
            while let Some(f) = a.next_outgoing() {
                b.inbound(&f).unwrap();
                progressed = true;
            }
            while let Some(f) = b.next_outgoing() {
                a.inbound(&f).unwrap();
                progressed = true;
            }
            if a.state() == SessionState::Established && b.state() == SessionState::Established {
                break;
            }
            if !progressed {
                break;
            }
        }
        assert_eq!(a.state(), SessionState::Established);
        assert_eq!(b.state(), SessionState::Established);
        let f = a.seal(0x12, b"b3-client-share").unwrap();
        b.inbound(&f).unwrap();
        assert_eq!(
            b.next_inbound().unwrap().1.as_slice(),
            b"b3-client-share".as_slice()
        );
        let (mut s0, mut s1) = establish(Mode::B3, Channel::ServerServer);
        let p = s0
            .seal(crate::frame::MSG_MODEB3_PEER_ROUND, b"round-request")
            .unwrap();
        s1.inbound(&p).unwrap();
        let (t, payload) = s1.next_inbound().unwrap();
        assert_eq!(t, crate::frame::MSG_MODEB3_PEER_ROUND);
        assert_eq!(payload.as_slice(), b"round-request".as_slice());
        let r = s1
            .seal(crate::frame::MSG_MODEB3_PEER_ROUND, b"round-reply")
            .unwrap();
        s0.inbound(&r).unwrap();
        assert_eq!(
            s0.next_inbound().unwrap().1.as_slice(),
            b"round-reply".as_slice()
        );
    }
}
