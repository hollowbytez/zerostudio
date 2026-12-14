use crate::crc::crc32c;
use crate::error::{CryptoError, Result};

pub const FRAME_MAGIC: [u8; 4] = *b"ZEON";
pub const PROTO_VER: u8 = 0x01;
pub const HEADER_LEN: usize = 64;
pub const TAG_LEN: usize = 16;
pub const DUAL_TAG_LEN: usize = 32;
pub const MAX_PLAIN_BUCKET: usize = 1_048_576;
pub const MIN_PLAIN_BUCKET: usize = 256;
pub const LEN_PREFIX_LEN: usize = 4;
pub const MAX_REAL_PER_FRAME: usize = MAX_PLAIN_BUCKET - LEN_PREFIX_LEN;
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_PLAIN_BUCKET + DUAL_TAG_LEN;
pub const FRAG_HEADER_LEN: usize = 24;
pub const MAX_HS_PAYLOAD: usize = MAX_FRAME_LEN - HEADER_LEN;
pub const REKEY_FRAME_LIMIT: u64 = 1_000_000;
pub const SHAPED_BUCKET_LEN: usize = 65_536;
pub const SHAPED_WIRE_LEN: usize = HEADER_LEN + SHAPED_BUCKET_LEN + DUAL_TAG_LEN;
pub const SHAPED_REAL_CAP: usize = SHAPED_BUCKET_LEN - LEN_PREFIX_LEN;

pub const FLAG_PADDED: u8 = 0x01;
pub const FLAG_CHAFF: u8 = 0x02;
pub const FLAG_FRAGMENTED: u8 = 0x04;
pub const FLAG_HANDSHAKE_PLAIN: u8 = 0x08;
const KNOWN_FLAGS: u8 = FLAG_PADDED | FLAG_CHAFF | FLAG_FRAGMENTED | FLAG_HANDSHAKE_PLAIN;

pub const MSG_HELLO_CLIENT: u8 = 0x00;
pub const MSG_HELLO_SERVER: u8 = 0x01;
pub const MSG_FINISHED_CLIENT: u8 = 0x02;
pub const MSG_FINISHED_SERVER: u8 = 0x03;
pub const MSG_COOKIE_REQUEST: u8 = 0x04;
pub const MSG_COOKIE_REPLY: u8 = 0x05;
pub const MSG_JOB_MANIFEST: u8 = 0x10;
pub const MSG_MANIFEST_ACK: u8 = 0x11;
pub const MSG_TENSOR_CONDITION: u8 = 0x12;
pub const MSG_TENSOR_INPUT: u8 = 0x13;
pub const MSG_TENSOR_NOISE: u8 = 0x14;
pub const MSG_STEP_COMMIT: u8 = 0x20;
pub const MSG_TENSOR_LATENT: u8 = 0x21;
pub const MSG_ATTESTATION_CHUNK: u8 = 0x30;
pub const MSG_SHARE_OFFER: u8 = 0x31;
pub const MSG_HAYSTACK_BATCH: u8 = 0x32;
pub const MSG_SHARE_TENSOR: u8 = 0x40;
pub const MSG_MPC_OPENING: u8 = 0x41;
pub const MSG_MPC_STEP_DONE: u8 = 0x42;
pub const MSG_MODEB3_PEER_ROUND: u8 = 0x43;
pub const MSG_RESULT_LATENT: u8 = 0x50;
pub const MSG_RESULT_DONE: u8 = 0x51;
pub const MSG_HAYSTACK_RESULT: u8 = 0x52;
pub const MSG_KEY_RELEASE: u8 = 0x60;
pub const MSG_ERROR: u8 = 0x7E;
pub const MSG_CLOSE: u8 = 0x7F;
pub const MSG_CHAFF: u8 = 0xFF;

pub fn is_known_msg_type(msg_type: u8) -> bool {
    matches!(
        msg_type,
        MSG_HELLO_CLIENT
            | MSG_HELLO_SERVER
            | MSG_FINISHED_CLIENT
            | MSG_FINISHED_SERVER
            | MSG_COOKIE_REQUEST
            | MSG_COOKIE_REPLY
            | MSG_JOB_MANIFEST
            | MSG_MANIFEST_ACK
            | MSG_TENSOR_CONDITION
            | MSG_TENSOR_INPUT
            | MSG_TENSOR_NOISE
            | MSG_STEP_COMMIT
            | MSG_TENSOR_LATENT
            | MSG_ATTESTATION_CHUNK
            | MSG_SHARE_OFFER
            | MSG_HAYSTACK_BATCH
            | MSG_SHARE_TENSOR
            | MSG_MPC_OPENING
            | MSG_MPC_STEP_DONE
            | MSG_MODEB3_PEER_ROUND
            | MSG_RESULT_LATENT
            | MSG_RESULT_DONE
            | MSG_HAYSTACK_RESULT
            | MSG_KEY_RELEASE
            | MSG_ERROR
            | MSG_CLOSE
            | MSG_CHAFF
    )
}

pub fn is_frag_type(msg_type: u8) -> bool {
    matches!(
        msg_type,
        MSG_TENSOR_CONDITION
            | MSG_TENSOR_INPUT
            | MSG_TENSOR_NOISE
            | MSG_TENSOR_LATENT
            | MSG_ATTESTATION_CHUNK
            | MSG_SHARE_OFFER
            | MSG_SHARE_TENSOR
            | MSG_MPC_OPENING
            | MSG_MODEB3_PEER_ROUND
            | MSG_HAYSTACK_BATCH
            | MSG_HAYSTACK_RESULT
            | MSG_RESULT_LATENT
    )
}

pub fn direction_allowed(msg_type: u8, dir: u8) -> bool {
    match msg_type {
        MSG_HELLO_CLIENT | MSG_COOKIE_REQUEST | MSG_FINISHED_CLIENT | MSG_JOB_MANIFEST
        | MSG_TENSOR_CONDITION | MSG_TENSOR_INPUT | MSG_TENSOR_NOISE | MSG_SHARE_OFFER
        | MSG_KEY_RELEASE => dir == 0 || dir == 2,
        MSG_HAYSTACK_BATCH => dir == 0,
        MSG_HELLO_SERVER
        | MSG_COOKIE_REPLY
        | MSG_FINISHED_SERVER
        | MSG_MANIFEST_ACK
        | MSG_ATTESTATION_CHUNK
        | MSG_RESULT_LATENT
        | MSG_RESULT_DONE => dir == 1 || dir == 3,
        MSG_HAYSTACK_RESULT => dir == 1,
        MSG_SHARE_TENSOR | MSG_MPC_OPENING | MSG_MPC_STEP_DONE | MSG_MODEB3_PEER_ROUND => {
            dir == 2 || dir == 3
        }
        MSG_STEP_COMMIT | MSG_TENSOR_LATENT | MSG_ERROR | MSG_CLOSE | MSG_CHAFF => dir <= 3,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    A,
    B,
    C,
    Haystack,
    B3,
    None,
}

impl Mode {
    pub fn byte(self) -> u8 {
        match self {
            Mode::A => 0,
            Mode::B => 1,
            Mode::C => 2,
            Mode::Haystack => 3,
            Mode::B3 => 4,
            Mode::None => 0xFF,
        }
    }

    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Mode::A),
            1 => Ok(Mode::B),
            2 => Ok(Mode::C),
            3 => Ok(Mode::Haystack),
            4 => Ok(Mode::B3),
            0xFF => Ok(Mode::None),
            _ => Err(CryptoError::HandshakeState),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::A => "A",
            Mode::B => "B",
            Mode::C => "C",
            Mode::Haystack => "HAYSTACK",
            Mode::B3 => "MODE_B3",
            Mode::None => "NONE",
        }
    }

    pub fn from_name(s: &str) -> Result<Self> {
        match s {
            "A" => Ok(Mode::A),
            "B" => Ok(Mode::B),
            "C" => Ok(Mode::C),
            "HAYSTACK" => Ok(Mode::Haystack),
            "MODE_B3" | "B3" => Ok(Mode::B3),
            _ => Err(CryptoError::ModeNotAllowed),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    Client,
    Worker,
    Server0,
    Server1,
}

impl NodeRole {
    pub fn name(self) -> &'static str {
        match self {
            NodeRole::Client => "client",
            NodeRole::Worker => "worker",
            NodeRole::Server0 => "server0",
            NodeRole::Server1 => "server1",
        }
    }

    pub fn from_name(s: &str) -> Result<Self> {
        match s {
            "client" => Ok(NodeRole::Client),
            "worker" => Ok(NodeRole::Worker),
            "server0" => Ok(NodeRole::Server0),
            "server1" => Ok(NodeRole::Server1),
            _ => Err(CryptoError::internal("unknown role")),
        }
    }

    pub fn is_initiator(self) -> bool {
        matches!(self, NodeRole::Client | NodeRole::Server0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    ClientWorker,
    ServerServer,
}

impl Channel {
    pub fn from_name(s: &str) -> Result<Self> {
        match s {
            "client_worker" => Ok(Channel::ClientWorker),
            "server_server" => Ok(Channel::ServerServer),
            _ => Err(CryptoError::internal("unknown channel")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub msg_type: u8,
    pub flags: u8,
    pub mode: Mode,
    pub total_len: u32,
    pub job_id: [u8; 16],
    pub frame_id: [u8; 16],
    pub seq: u64,
    pub epoch: u32,
    pub dir: u8,
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(&FRAME_MAGIC);
        h[4] = PROTO_VER;
        h[5] = self.msg_type;
        h[6] = self.flags;
        h[7] = self.mode.byte();
        h[8..12].copy_from_slice(&self.total_len.to_le_bytes());
        h[12..28].copy_from_slice(&self.job_id);
        h[28..44].copy_from_slice(&self.frame_id);
        h[44..52].copy_from_slice(&self.seq.to_le_bytes());
        h[52..56].copy_from_slice(&self.epoch.to_le_bytes());
        h[56] = self.dir;
        let crc = crc32c(&h[0..60]);
        h[60..64].copy_from_slice(&crc.to_le_bytes());
        h
    }

    pub fn from_bytes(h: &[u8]) -> Result<Self> {
        if h.len() != HEADER_LEN {
            return Err(CryptoError::FrameTruncated);
        }
        if h[0..4] != FRAME_MAGIC {
            return Err(CryptoError::BadMagic);
        }
        if h[4] != PROTO_VER {
            return Err(CryptoError::BadVersion);
        }
        let stored_crc = u32::from_le_bytes(h[60..64].try_into().unwrap());
        if crc32c(&h[0..60]) != stored_crc {
            return Err(CryptoError::BadHeaderCrc);
        }
        if h[57] != 0 || h[58] != 0 || h[59] != 0 {
            return Err(CryptoError::BadHeaderCrc);
        }
        let flags = h[6];
        if flags & !KNOWN_FLAGS != 0 {
            return Err(CryptoError::BadHeaderCrc);
        }
        let total_len = u32::from_le_bytes(h[8..12].try_into().unwrap());
        if (total_len as usize) > MAX_FRAME_LEN {
            return Err(CryptoError::FrameTooLarge);
        }
        if (total_len as usize) < HEADER_LEN {
            return Err(CryptoError::FrameTruncated);
        }
        let mut job_id = [0u8; 16];
        job_id.copy_from_slice(&h[12..28]);
        let mut frame_id = [0u8; 16];
        frame_id.copy_from_slice(&h[28..44]);
        Ok(Self {
            msg_type: h[5],
            flags,
            mode: Mode::from_byte(h[7])?,
            total_len,
            job_id,
            frame_id,
            seq: u64::from_le_bytes(h[44..52].try_into().unwrap()),
            epoch: u32::from_le_bytes(h[52..56].try_into().unwrap()),
            dir: h[56],
        })
    }
}

pub fn bucket_for_real(real_len: usize) -> Result<usize> {
    let need = real_len
        .checked_add(LEN_PREFIX_LEN)
        .ok_or(CryptoError::FrameTooLarge)?;
    if need > MAX_PLAIN_BUCKET {
        return Err(CryptoError::FrameTooLarge);
    }
    let mut bucket = MIN_PLAIN_BUCKET;
    while bucket < need {
        bucket *= 2;
    }
    Ok(bucket)
}

pub fn bucket_valid(bucket: usize) -> bool {
    (MIN_PLAIN_BUCKET..=MAX_PLAIN_BUCKET).contains(&bucket) && bucket.is_power_of_two()
}

pub fn nonce24(dir: u8, epoch: u32, seq: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[0] = dir;
    n[1..4].copy_from_slice(&epoch.to_be_bytes()[1..4]);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

pub fn nonce12(dir: u8, epoch: u32, seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[1..4].copy_from_slice(&epoch.to_be_bytes()[1..4]);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worked_example_header_crc() {
        let mut job_id = [0u8; 16];
        for (i, b) in job_id.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut frame_id = [0u8; 16];
        for (i, b) in frame_id.iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        let header = Header {
            msg_type: MSG_TENSOR_CONDITION,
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
        let expected_prefix: [u8; 60] = [
            0x5a, 0x45, 0x4f, 0x4e, 0x01, 0x12, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(&bytes[0..60], &expected_prefix);
        assert_eq!(&bytes[60..64], &[0x22, 0x51, 0xe5, 0xe7]);
        assert_eq!(Header::from_bytes(&bytes).unwrap(), header);
    }

    #[test]
    fn nonce_example() {
        assert_eq!(nonce12(0, 0, 1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let n = nonce12(3, 0x010203, 0xAABBCCDDEEFF0011);
        assert_eq!(n[0], 3);
        assert_eq!(&n[1..4], &[1, 2, 3]);
        assert_eq!(n[4..12], 0xAABBCCDDEEFF0011u64.to_be_bytes());
    }

    #[test]
    fn bucket_boundaries() {
        assert_eq!(bucket_for_real(0).unwrap(), 256);
        assert_eq!(bucket_for_real(252).unwrap(), 256);
        assert_eq!(bucket_for_real(253).unwrap(), 512);
        assert_eq!(
            bucket_for_real(MAX_REAL_PER_FRAME).unwrap(),
            MAX_PLAIN_BUCKET
        );
        assert!(bucket_for_real(MAX_REAL_PER_FRAME + 1).is_err());
    }

    #[test]
    fn bad_crc_and_magic_rejected() {
        let header = Header {
            msg_type: 0x12,
            flags: FLAG_PADDED,
            mode: Mode::A,
            total_len: 336,
            job_id: [0u8; 16],
            frame_id: [1u8; 16],
            seq: 0,
            epoch: 0,
            dir: 0,
        };
        let mut bytes = header.to_bytes();
        bytes[10] ^= 1;
        assert!(matches!(
            Header::from_bytes(&bytes),
            Err(CryptoError::BadHeaderCrc)
        ));
        let mut bytes2 = header.to_bytes();
        bytes2[0] = 0;
        let crc = crc32c(&bytes2[0..60]);
        bytes2[60..64].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            Header::from_bytes(&bytes2),
            Err(CryptoError::BadMagic)
        ));
    }
}
