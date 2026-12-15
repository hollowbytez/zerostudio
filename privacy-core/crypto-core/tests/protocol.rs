use proptest::prelude::*;
use zeon_core::config::{
    JobContext, NodeConfig, PeerConfig, ProviderManifest, check_provider_independence,
};
use zeon_core::crc::crc32c;
use zeon_core::error::CryptoError;
use zeon_core::frame::{
    Channel, FLAG_PADDED, HEADER_LEN, Header, MAX_FRAME_LEN, MAX_REAL_PER_FRAME, Mode, NodeRole,
    bucket_for_real, bucket_valid, nonce12,
};
use zeon_core::identity::{IdentitySecrets, check_library_lengths, sha512};
use zeon_core::session::{Session, x25519_shared};
use zeon_core::tensor::{FLAG_CONTINUOUS, ztensor_build, ztensor_parse};
use zeon_core::vault::{VaultHandle, profile_params, vault_create};

fn node(role: NodeRole, peer_role: NodeRole, node_id: &str) -> NodeConfig {
    NodeConfig {
        role,
        node_id: node_id.to_string(),
        identity: IdentitySecrets::generate().unwrap(),
        peer: PeerConfig {
            peer_id: String::new(),
            role: peer_role,
            x25519_static_pk: [0u8; 32],
            mldsa87_pk: Vec::new(),
            slh_dsa_pk: Vec::new(),
            provider_manifest_sha512: [7u8; 64],
            tee_policy_sha512: None,
            allowed_modes: vec![Mode::A, Mode::B, Mode::C],
        },
        own_provider_manifest_sha512: [7u8; 64],
        own_tee_policy_sha512: None,
    }
}

fn pin(a: &mut NodeConfig, b: &mut NodeConfig) {
    a.peer.peer_id = b.node_id.clone();
    b.peer.peer_id = a.node_id.clone();
    a.peer.x25519_static_pk = b.identity.x_pk;
    a.peer.mldsa87_pk = b.identity.mldsa_pk.clone();
    a.peer.slh_dsa_pk = b.identity.slh_pk.clone();
    b.peer.x25519_static_pk = a.identity.x_pk;
    b.peer.mldsa87_pk = a.identity.mldsa_pk.clone();
    b.peer.slh_dsa_pk = a.identity.slh_pk.clone();
}

fn job(mode: Mode) -> JobContext {
    JobContext {
        job_id: [42u8; 16],
        mode,
        manifest_sha512: sha512(b"manifest-bytes"),
        role_override: None,
        channel_override: None,
        provider_a: None,
        provider_b: None,
    }
}

fn pair(mode: Mode, channel: Channel) -> (NodeConfig, NodeConfig, JobContext) {
    let (ra, rb) = match channel {
        Channel::ClientWorker => (NodeRole::Client, NodeRole::Worker),
        Channel::ServerServer => (NodeRole::Server0, NodeRole::Server1),
    };
    let mut a = node(
        ra,
        rb,
        if ra == NodeRole::Client {
            "client-1"
        } else {
            "server-0"
        },
    );
    let mut b = node(
        rb,
        ra,
        if rb == NodeRole::Worker {
            "worker-1"
        } else {
            "server-1"
        },
    );
    if mode == Mode::C {
        a.peer.tee_policy_sha512 = Some([3u8; 64]);
        b.own_tee_policy_sha512 = Some([3u8; 64]);
    }
    pin(&mut a, &mut b);
    (a, b, job(mode))
}

fn establish(mode: Mode, channel: Channel) -> (Session, Session) {
    let (ca, cb, job) = pair(mode, channel);
    let mut sa = Session::new(ca, job.clone(), channel).unwrap();
    let mut sb = Session::new(cb, job, channel).unwrap();
    if mode == Mode::C {
        sb.set_attestation_evidence(b"evidence-bytes");
    }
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
        if mode == Mode::C
            && sa.state_name() == "ATTEST_WAIT"
            && let Some(ev) = sa.pending_attestation()
        {
            let hex = sha512(&ev)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            sa.attest_ok(&hex).unwrap();
            progressed = true;
        }
        if sa.state_name() == "ESTABLISHED" && sb.state_name() == "ESTABLISHED" {
            break;
        }
        if !progressed {
            break;
        }
    }
    assert_eq!(sa.state_name(), "ESTABLISHED");
    assert_eq!(sb.state_name(), "ESTABLISHED");
    (sa, sb)
}

#[test]
fn library_lengths_asserted() {
    check_library_lengths().unwrap();
    assert_eq!(profile_params(0).unwrap().m_kib, 1_048_576);
    assert_eq!(profile_params(1).unwrap().m_kib, 65_536);
}

#[test]
fn bucket_boundary_frame_sizes() {
    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let cases: [(usize, usize); 4] = [
        (0, 352),
        (252, 352),
        (253, 64 + 512 + 32),
        (508, 64 + 512 + 32),
    ];
    for (len, wire_len) in cases {
        let payload = vec![0xAB; len];
        let frame = a.seal(0x12, &payload).unwrap();
        assert_eq!(frame.len(), wire_len, "payload {len}");
        assert_eq!(&frame[0..4], b"ZEON");
        b.inbound(&frame).unwrap();
        let (_t, got) = b.next_inbound().unwrap();
        assert_eq!(got, payload);
    }
    let big = a.seal(0x20, &vec![1u8; MAX_REAL_PER_FRAME]).unwrap();
    assert_eq!(big.len(), MAX_FRAME_LEN);
    b.inbound(&big).unwrap();
    assert_eq!(b.next_inbound().unwrap().1.len(), MAX_REAL_PER_FRAME);
    assert!(a.seal(0x10, &vec![0u8; MAX_REAL_PER_FRAME + 1]).is_err());
}

#[test]
fn worked_header_vector() {
    let mut job_id = [0u8; 16];
    for (i, b) in job_id.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut frame_id = [0u8; 16];
    for (i, b) in frame_id.iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    let header = Header {
        msg_type: 0x12,
        flags: FLAG_PADDED,
        mode: Mode::A,
        total_len: 336,
        job_id,
        frame_id,
        seq: 1,
        epoch: 0,
        dir: 0,
    };
    let bytes = header.to_bytes();
    assert_eq!(&bytes[60..64], &[0x22, 0x51, 0xe5, 0xe7]);
    assert_eq!(nonce12(0, 0, 1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn mode_a_manifest_flow() {
    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let manifest = b"manifest-bytes";
    let f = a.seal(0x10, manifest).unwrap();
    b.inbound(&f).unwrap();
    let (t, payload) = b.next_inbound().unwrap();
    assert_eq!(t, 0x10);
    assert_eq!(payload, manifest);
}

#[test]
fn manifest_hash_mismatch_rejected() {
    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let f = a.seal(0x10, b"other-manifest").unwrap();
    assert!(matches!(b.inbound(&f), Err(CryptoError::ManifestInvalid)));
}

#[test]
fn mode_c_full_flow() {
    let (mut a, mut b) = establish(Mode::C, Channel::ClientWorker);
    let f = a.seal(0x12, b"tee-tensor").unwrap();
    assert_eq!(b.open(&f).unwrap().1, b"tee-tensor");
}

#[test]
fn attestation_reject_clears_session() {
    let (ca, cb, job) = pair(Mode::C, Channel::ClientWorker);
    let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
    let mut sb = Session::new(cb, job, Channel::ClientWorker).unwrap();
    sb.set_attestation_evidence(b"evidence-bytes");
    for _ in 0..16 {
        let mut progressed = false;
        while let Some(f) = sa.next_outgoing() {
            sb.inbound(&f).unwrap();
            progressed = true;
        }
        while let Some(f) = sb.next_outgoing() {
            sa.inbound(&f).unwrap();
            progressed = true;
        }
        if sa.state_name() == "ATTEST_WAIT" || !progressed {
            break;
        }
    }
    assert_eq!(sa.state_name(), "ATTEST_WAIT");
    let wrong = "00".repeat(64);
    assert!(matches!(
        sa.attest_ok(&wrong),
        Err(CryptoError::AttestationReject)
    ));
    assert_eq!(sa.state_name(), "CLOSED");
}

#[test]
fn mode_c_zero_attestation_hash_rejected() {
    let (ca, cb, job) = pair(Mode::C, Channel::ClientWorker);
    let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
    let mut sb = Session::new(cb, job, Channel::ClientWorker).unwrap();
    for _ in 0..16 {
        let mut progressed = false;
        while let Some(f) = sa.next_outgoing() {
            sb.inbound(&f).unwrap();
            progressed = true;
        }
        let mut rejected = false;
        while let Some(f) = sb.next_outgoing() {
            if sa.inbound(&f).is_err() {
                rejected = true;
                break;
            }
            progressed = true;
        }
        if rejected {
            assert_eq!(sa.state_name(), "CLOSED");
            return;
        }
        if !progressed {
            break;
        }
    }
    panic!("zero attestation hash was not rejected");
}

#[test]
fn mode_b_server_channel() {
    let (mut a, mut b) = establish(Mode::B, Channel::ServerServer);
    let f = a.seal(0x40, b"share").unwrap();
    assert_eq!(b.open(&f).unwrap().1, b"share");
    let g = b.seal(0x41, b"opening").unwrap();
    assert_eq!(a.open(&g).unwrap().1, b"opening");
}

#[test]
fn mode_not_allowed_cases() {
    let (mut ca, cb, mut job) = pair(Mode::A, Channel::ClientWorker);
    ca.peer.allowed_modes = vec![Mode::B];
    assert!(matches!(
        Session::new(ca, job.clone(), Channel::ClientWorker),
        Err(CryptoError::ModeNotAllowed)
    ));
    job.mode = Mode::C;
    let mut cb2 = cb;
    cb2.own_tee_policy_sha512 = None;
    assert!(matches!(
        Session::new(cb2, job.clone(), Channel::ClientWorker),
        Err(CryptoError::ModeNotAllowed)
    ));
    let (ca, _cb, job_c) = pair(Mode::A, Channel::ServerServer);
    let mut job_c = job_c;
    job_c.mode = Mode::C;
    assert!(Session::new(ca, job_c, Channel::ServerServer).is_err());
}

#[test]
fn header_validation_codes() {
    let (_a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let mut bad_magic = vec![0u8; 64];
    bad_magic[0] = 0;
    assert!(matches!(b.inbound(&bad_magic), Err(CryptoError::BadMagic)));

    let (_a2, mut b2) = establish(Mode::A, Channel::ClientWorker);
    let mut bad_crc_header = Header {
        msg_type: 0x12,
        flags: FLAG_PADDED,
        mode: Mode::A,
        total_len: 336,
        job_id: [42u8; 16],
        frame_id: [1u8; 16],
        seq: 2,
        epoch: 0,
        dir: 0,
    };
    let mut bytes = bad_crc_header.to_bytes().to_vec();
    bytes[10] ^= 1;
    assert!(matches!(b2.inbound(&bytes), Err(CryptoError::BadHeaderCrc)));
    bad_crc_header.total_len = (MAX_FRAME_LEN + 16) as u32;
    assert!(matches!(
        Header::from_bytes(&bad_crc_header.to_bytes()),
        Err(CryptoError::FrameTooLarge)
    ));
    let mut ver = bad_crc_header.to_bytes();
    ver[4] = 9;
    let crc = crc32c(&ver[0..60]);
    ver[60..64].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        Header::from_bytes(&ver),
        Err(CryptoError::BadVersion)
    ));
}

#[test]
fn negative_frame_codes() {
    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let _f1 = a.seal(0x12, b"first").unwrap();
    let f2 = a.seal(0x12, b"second").unwrap();
    assert!(matches!(b.inbound(&f2), Err(CryptoError::SeqMismatch)));

    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let f = a.seal(0x12, b"payload").unwrap();
    let mut tampered = f.clone();
    tampered[70] ^= 1;
    assert!(matches!(
        b.inbound(&tampered),
        Err(CryptoError::AeadAuthFail)
    ));

    let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let f = a.seal(0x12, b"payload").unwrap();
    let mut bad_bucket = f[..HEADER_LEN].to_vec();
    let mut hdr: [u8; 64] = bad_bucket[..64].try_into().unwrap();
    hdr[8..12].copy_from_slice(&(64u32 + 300 + 32).to_le_bytes());
    let crc = crc32c(&hdr[0..60]);
    hdr[60..64].copy_from_slice(&crc.to_le_bytes());
    bad_bucket = hdr.to_vec();
    bad_bucket.resize(64 + 300 + 32, 0x55);
    assert!(matches!(
        b.inbound(&bad_bucket),
        Err(CryptoError::BadPaddingLen)
    ));

    let (ca, _cb, job) = pair(Mode::A, Channel::ClientWorker);
    let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
    assert!(matches!(
        sa.seal(0x12, b"x"),
        Err(CryptoError::HandshakeState)
    ));
    assert!(matches!(
        sa.seal(0x99, b"x"),
        Err(CryptoError::UnknownMsgType)
    ));
}

#[test]
fn epoch_skip_and_wrong_direction() {
    let (_a, mut b) = establish(Mode::A, Channel::ClientWorker);
    let mut header = Header {
        msg_type: 0x12,
        flags: FLAG_PADDED,
        mode: Mode::A,
        total_len: 336,
        job_id: [42u8; 16],
        frame_id: [8u8; 16],
        seq: 0,
        epoch: 5,
        dir: 0,
    };
    assert!(matches!(
        b.open(
            &header
                .to_bytes()
                .to_vec()
                .into_iter()
                .chain(vec![0u8; 272])
                .collect::<Vec<_>>()
        ),
        Err(CryptoError::EpochSkip) | Err(CryptoError::FrameTruncated)
    ));
    let (_a2, mut b) = establish(Mode::A, Channel::ClientWorker);
    header.epoch = 0;
    header.seq = 2;
    header.dir = 1;
    let mut frame = header.to_bytes().to_vec();
    frame.resize(336, 0u8);
    assert!(matches!(b.open(&frame), Err(CryptoError::WrongDirection)));
}

#[test]
fn handshake_tamper_codes() {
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
    assert!(matches!(sb.inbound(&hello), Err(CryptoError::PinMismatch)));

    let (ca, cb, job) = pair(Mode::A, Channel::ClientWorker);
    let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
    let mut sb = Session::new(cb, job.clone(), Channel::ClientWorker).unwrap();
    let mut hello = hello_client_frame(&mut sa, &mut sb);
    for byte in hello.iter_mut().take(64 + 32 + 100).skip(64 + 32) {
        *byte = 0xFF;
    }
    assert!(matches!(sb.inbound(&hello), Err(CryptoError::MlkemFail)));

    let (ca, cb, job) = pair(Mode::A, Channel::ClientWorker);
    let mut sa = Session::new(ca, job.clone(), Channel::ClientWorker).unwrap();
    let mut sb = Session::new(cb, job, Channel::ClientWorker).unwrap();
    let hello = hello_client_frame(&mut sa, &mut sb);
    sb.inbound(&hello).unwrap();
    let mut hello_s = sb.next_outgoing().unwrap();
    let last = hello_s.len() - 10;
    hello_s[last] ^= 1;
    assert!(matches!(
        sa.inbound(&hello_s),
        Err(CryptoError::SlhVerifyFail)
    ));
}

#[test]
fn x25519_bad_point_and_vault_codes() {
    assert!(matches!(
        x25519_shared(&[1u8; 32], &[0u8; 32]),
        Err(CryptoError::X25519BadPoint)
    ));
    let file = vault_create(b"Tr7!wqZ9mK2pX8vLxQ4!z", 1).unwrap();
    assert!(matches!(
        VaultHandle::unlock(b"wrong-wrong-wrong", &file),
        Err(CryptoError::VaultUnwrapFail)
    ));
    let mut bad = file.clone();
    bad[12..16].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        VaultHandle::unlock(b"Tr7!wqZ9mK2pX8vLxQ4!z", &bad),
        Err(CryptoError::VaultParamsInvalid)
    ));
}

#[test]
fn tensor_codes() {
    let mut blob = ztensor_build(2, &[2, 2], &[0u8; 8], FLAG_CONTINUOUS).unwrap();
    blob[97] ^= 1;
    assert!(matches!(
        ztensor_parse(&blob),
        Err(CryptoError::TensorHashMismatch)
    ));
    let mut blob2 = ztensor_build(2, &[2, 2], &[0u8; 8], FLAG_CONTINUOUS).unwrap();
    blob2[6] = 9;
    let crc = crc32c(&blob2[0..88]);
    blob2[88..92].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        ztensor_parse(&blob2),
        Err(CryptoError::TensorHeaderInvalid)
    ));
}

#[test]
fn provider_independence_refusal() {
    let a = ProviderManifest {
        provider_id: "s0".into(),
        operator_id: "google".into(),
        parent_id: None,
        jurisdiction: "US".into(),
        hypervisor_operator: "gcp".into(),
    };
    let b = ProviderManifest {
        provider_id: "s1".into(),
        operator_id: "google".into(),
        parent_id: None,
        jurisdiction: "US".into(),
        hypervisor_operator: "gcp".into(),
    };
    assert!(matches!(
        check_provider_independence(&a, &b),
        Err(CryptoError::ProviderNotIndependent)
    ));
}

#[test]
fn frame_mutation_never_accepted() {
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..30 {
        let (mut a, mut b) = establish(Mode::A, Channel::ClientWorker);
        let frame = a.seal(0x12, b"mutation-marker-payload").unwrap();
        let mut bad = frame.clone();
        for _ in 0..(1 + next() % 3) {
            let pos = (next() as usize) % bad.len();
            let bit = 1u8 << (next() % 8);
            bad[pos] ^= bit;
        }
        assert!(b.open(&bad).is_err());
    }
}

proptest! {
    #[test]
    fn bucket_invariants(n in 0usize..(MAX_REAL_PER_FRAME + 65)) {
        match bucket_for_real(n) {
            Ok(bucket) => {
                prop_assert!(bucket_valid(bucket));
                prop_assert!(bucket >= n + 4);
            }
            Err(_) => prop_assert!(n + 4 > 1_048_576),
        }
    }

    #[test]
    fn header_roundtrip(
        msg_type in any::<u8>(),
        seq in any::<u64>(),
        epoch in any::<u32>(),
        dir in 0u8..4u8,
        total_len in 64u32..(MAX_FRAME_LEN as u32),
    ) {
        let header = Header {
            msg_type,
            flags: 1,
            mode: Mode::B,
            total_len,
            job_id: [3u8; 16],
            frame_id: [4u8; 16],
            seq,
            epoch,
            dir,
        };
        let bytes = header.to_bytes();
        prop_assert_eq!(Header::from_bytes(&bytes).unwrap(), header);
    }

    #[test]
    fn tensor_roundtrip(shape in prop::collection::vec(1u32..32, 1..=4), dtype in 1u8..=7u8) {
        let elem = match dtype { 1 | 2 => 2usize, 3 | 5 => 4, 4 => 8, _ => 1 };
        let count: usize = shape.iter().product::<u32>() as usize;
        let data = vec![0xABu8; count * elem];
        let blob = ztensor_build(dtype, &shape, &data, FLAG_CONTINUOUS).unwrap();
        let info = ztensor_parse(&blob).unwrap();
        prop_assert_eq!(info.shape, shape);
        prop_assert_eq!(info.dtype, dtype);
    }
}
